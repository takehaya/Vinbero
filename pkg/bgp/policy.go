package bgp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
)

var (
	ErrDefinedSetNotFound       = errors.New("bgp: defined set not found")
	ErrDefinedSetInUse          = errors.New("bgp: defined set is referenced by a policy")
	ErrPolicyNotFound           = errors.New("bgp: policy not found")
	ErrPolicyInUse              = errors.New("bgp: policy is referenced by an assignment")
	ErrPolicyAssignmentNotFound = errors.New("bgp: policy assignment not found")
)

const (
	PolicyTargetGlobal    = "global"
	MaxPolicyNameLen      = 128
	MaxAsPrependRepeat    = 32
	asPathRegexpDelimiter = `(^|[,{}() ]|$)`
)

type DefinedSetType string

const (
	DefinedSetPrefix         DefinedSetType = "prefix"
	DefinedSetNeighbor       DefinedSetType = "neighbor"
	DefinedSetAsPath         DefinedSetType = "as_path"
	DefinedSetCommunity      DefinedSetType = "community"
	DefinedSetExtCommunity   DefinedSetType = "ext_community"
	DefinedSetLargeCommunity DefinedSetType = "large_community"
)

func ParseDefinedSetType(raw string) (DefinedSetType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prefix":
		return DefinedSetPrefix, nil
	case "neighbor":
		return DefinedSetNeighbor, nil
	case "as_path", "as-path":
		return DefinedSetAsPath, nil
	case "community":
		return DefinedSetCommunity, nil
	case "ext_community", "ext-community":
		return DefinedSetExtCommunity, nil
	case "large_community", "large-community":
		return DefinedSetLargeCommunity, nil
	default:
		return "", fmt.Errorf("unknown defined set type %q (want prefix|neighbor|as_path|community|ext_community|large_community)", raw)
	}
}

func (t DefinedSetType) Valid() bool {
	_, err := ParseDefinedSetType(string(t))
	return err == nil
}

type DefinedSetKey struct {
	Type DefinedSetType
	Name string
}

type PrefixMatch struct {
	CIDR          string
	MaskLengthMin uint8
	MaskLengthMax uint8
}

type DefinedSet struct {
	Type     DefinedSetType
	Name     string
	List     []string
	Prefixes []PrefixMatch
}

type MatchSetOption string

const (
	MatchSetAny    MatchSetOption = "any"
	MatchSetAll    MatchSetOption = "all"
	MatchSetInvert MatchSetOption = "invert"
)

func ParseMatchSetOption(raw string) (MatchSetOption, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "any":
		return MatchSetAny, nil
	case "all":
		return MatchSetAll, nil
	case "invert":
		return MatchSetInvert, nil
	default:
		return "", fmt.Errorf("unknown match set option %q (want any|all|invert)", raw)
	}
}

func (o MatchSetOption) Normalized() MatchSetOption {
	if o == "" {
		return MatchSetAny
	}
	return o
}

type MatchSetRef struct {
	Name   string
	Option MatchSetOption
}

type AsPathLengthOp string

const (
	AsPathLengthEq AsPathLengthOp = "eq"
	AsPathLengthGe AsPathLengthOp = "ge"
	AsPathLengthLe AsPathLengthOp = "le"
)

func ParseAsPathLengthOp(raw string) (AsPathLengthOp, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "eq", "=":
		return AsPathLengthEq, nil
	case "ge", ">=":
		return AsPathLengthGe, nil
	case "le", "<=":
		return AsPathLengthLe, nil
	default:
		return "", fmt.Errorf("unknown as_path_length operator %q (want eq|ge|le)", raw)
	}
}

type AsPathLengthMatch struct {
	Op    AsPathLengthOp
	Value uint32
}

type PolicyConditions struct {
	PrefixSet         *MatchSetRef
	NeighborSet       *MatchSetRef
	AsPathSet         *MatchSetRef
	CommunitySet      *MatchSetRef
	ExtCommunitySet   *MatchSetRef
	LargeCommunitySet *MatchSetRef
	AsPathLength      *AsPathLengthMatch
	Families          []Family
}

type RouteDisposition string

const (
	RouteDispositionUnspecified RouteDisposition = ""
	RouteDispositionAccept      RouteDisposition = "accept"
	RouteDispositionReject      RouteDisposition = "reject"
)

func ParseRouteDisposition(raw string, allowUnspecified bool) (RouteDisposition, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		if allowUnspecified {
			return RouteDispositionUnspecified, nil
		}
		return "", errors.New("route disposition is required (want accept|reject)")
	case "accept":
		return RouteDispositionAccept, nil
	case "reject":
		return RouteDispositionReject, nil
	default:
		return "", fmt.Errorf("unknown route disposition %q (want accept|reject)", raw)
	}
}

type CommunityModOp string

const (
	CommunityModAdd     CommunityModOp = "add"
	CommunityModRemove  CommunityModOp = "remove"
	CommunityModReplace CommunityModOp = "replace"
)

func ParseCommunityModOp(raw string) (CommunityModOp, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "add":
		return CommunityModAdd, nil
	case "remove":
		return CommunityModRemove, nil
	case "replace":
		return CommunityModReplace, nil
	default:
		return "", fmt.Errorf("unknown community action op %q (want add|remove|replace)", raw)
	}
}

type CommunityModAction struct {
	Op     CommunityModOp
	Values []string
}

type MedModOp string

const (
	MedModSet MedModOp = "set"
	MedModAdd MedModOp = "add"
)

func ParseMedModOp(raw string) (MedModOp, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "set", "replace":
		return MedModSet, nil
	case "add", "mod":
		return MedModAdd, nil
	default:
		return "", fmt.Errorf("unknown med action op %q (want set|add)", raw)
	}
}

type MedModAction struct {
	Op    MedModOp
	Value int64
}

type AsPrependAction struct {
	ASN    uint32
	Repeat uint8
}

type PolicyActions struct {
	Disposition    RouteDisposition
	LocalPref      *uint32
	Med            *MedModAction
	AsPrepend      *AsPrependAction
	Community      *CommunityModAction
	ExtCommunity   *CommunityModAction
	LargeCommunity *CommunityModAction
	NextHop        string
}

type PolicyStatement struct {
	Name       string
	Conditions PolicyConditions
	Actions    PolicyActions
}

type RoutePolicy struct {
	Name       string
	Statements []PolicyStatement
}

type PolicyDirection string

const (
	PolicyDirectionImport PolicyDirection = "import"
	PolicyDirectionExport PolicyDirection = "export"
)

func ParsePolicyDirection(raw string) (PolicyDirection, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "import", "in":
		return PolicyDirectionImport, nil
	case "export", "out":
		return PolicyDirectionExport, nil
	default:
		return "", fmt.Errorf("unknown policy direction %q (want import|export)", raw)
	}
}

type PolicyAssignment struct {
	Target        string
	Direction     PolicyDirection
	Policies      []string
	DefaultAction RouteDisposition
}

type PolicyAssignmentKey struct {
	Target    string
	Direction PolicyDirection
}

func (a PolicyAssignment) Key() PolicyAssignmentKey {
	return PolicyAssignmentKey{Target: a.Target, Direction: a.Direction}
}

type PolicyController interface {
	PutDefinedSet(ctx context.Context, set DefinedSet) error
	DeleteDefinedSet(ctx context.Context, typ DefinedSetType, name string) error
	ListDefinedSets(ctx context.Context, typ DefinedSetType) ([]DefinedSet, error)
	PutPolicy(ctx context.Context, policy RoutePolicy) error
	DeletePolicy(ctx context.Context, name string) error
	ListPolicies(ctx context.Context) ([]RoutePolicy, error)
	SetPolicyAssignment(ctx context.Context, assignment PolicyAssignment, softReset bool) error
	DeletePolicyAssignment(ctx context.Context, target string, dir PolicyDirection, softReset bool) error
	ListPolicyAssignments(ctx context.Context) ([]PolicyAssignment, error)
}

// ValidatePolicyIdentifier forbids empty names, whitespace, control characters,
// and "/" so GoBGP's global statementMap can safely namespace statements as
// "<policy_name>/<stmt_name>" without collisions or ambiguity.
func ValidatePolicyIdentifier(kind, name string) error {
	if name == "" {
		return fmt.Errorf("%s name is required", kind)
	}
	if len(name) > MaxPolicyNameLen {
		return fmt.Errorf("%s name %q exceeds %d bytes", kind, name, MaxPolicyNameLen)
	}
	for _, r := range name {
		if r == '/' || r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("%s name %q contains forbidden character %q", kind, name, r)
		}
	}
	return nil
}

func NormalizePolicyTarget(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("policy assignment target is required (\"global\" or neighbor IP)")
	}
	if strings.EqualFold(s, PolicyTargetGlobal) {
		return PolicyTargetGlobal, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("policy assignment target %q: must be \"global\" or a valid IP address", raw)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("policy assignment target %q: IP zone is not supported", raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("policy assignment target %q: must be a unicast IP address", raw)
	}
	return addr.String(), nil
}

func (m PrefixMatch) Normalize() (PrefixMatch, bool, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(m.CIDR))
	if err != nil {
		return PrefixMatch{}, false, fmt.Errorf("prefix %q: %w", m.CIDR, err)
	}
	if p.Addr().Is4In6() {
		return PrefixMatch{}, false, fmt.Errorf("prefix %q: IPv4-mapped IPv6 prefix is not supported", m.CIDR)
	}
	masked := p.Masked()
	bits := uint8(masked.Bits())
	bitLen := uint8(masked.Addr().BitLen())
	minLen, maxLen := m.MaskLengthMin, m.MaskLengthMax
	switch {
	case minLen == 0 && maxLen == 0:
		minLen, maxLen = bits, bits
	case minLen == 0:
		minLen = bits
	case maxLen == 0:
		maxLen = bitLen
	}
	if minLen < bits || minLen > maxLen || maxLen > bitLen {
		return PrefixMatch{}, false, fmt.Errorf("prefix %s: invalid mask length range %d..%d (must satisfy %d <= min <= max <= %d)",
			masked, minLen, maxLen, bits, bitLen)
	}
	return PrefixMatch{
		CIDR:          masked.String(),
		MaskLengthMin: minLen,
		MaskLengthMax: maxLen,
	}, masked.Addr().Is4(), nil
}

func (d DefinedSet) Normalize() (DefinedSet, error) {
	typ, err := ParseDefinedSetType(string(d.Type))
	if err != nil {
		return DefinedSet{}, err
	}
	if err := ValidatePolicyIdentifier("defined set", d.Name); err != nil {
		return DefinedSet{}, err
	}
	if typ == DefinedSetPrefix {
		return normalizePrefixDefinedSet(d.Name, d.List, d.Prefixes)
	}
	return normalizeListDefinedSet(typ, d.Name, d.List, d.Prefixes)
}

func normalizePrefixDefinedSet(name string, list []string, prefixes []PrefixMatch) (DefinedSet, error) {
	if len(list) > 0 {
		return DefinedSet{}, fmt.Errorf("prefix defined set %q must use prefixes, not list", name)
	}
	if len(prefixes) == 0 {
		return DefinedSet{}, fmt.Errorf("prefix defined set %q must contain at least one prefix", name)
	}
	out := make([]PrefixMatch, 0, len(prefixes))
	var firstIs4 bool
	for i, pm := range prefixes {
		norm, is4, err := pm.Normalize()
		if err != nil {
			return DefinedSet{}, fmt.Errorf("prefix defined set %q[%d]: %w", name, i, err)
		}
		if i == 0 {
			firstIs4 = is4
		} else if is4 != firstIs4 {
			return DefinedSet{}, fmt.Errorf("prefix defined set %q: cannot mix IPv4 and IPv6 prefixes in one set", name)
		}
		out = append(out, norm)
	}
	return DefinedSet{Type: DefinedSetPrefix, Name: name, Prefixes: out}, nil
}

func normalizeListDefinedSet(typ DefinedSetType, name string, list []string, prefixes []PrefixMatch) (DefinedSet, error) {
	if len(prefixes) > 0 {
		return DefinedSet{}, fmt.Errorf("%s defined set %q must use list, not prefixes", typ, name)
	}
	if len(list) == 0 {
		return DefinedSet{}, fmt.Errorf("%s defined set %q must contain at least one entry", typ, name)
	}
	out := make([]string, 0, len(list))
	for i, raw := range list {
		entry, err := validateDefinedSetEntry(typ, raw)
		if err != nil {
			return DefinedSet{}, fmt.Errorf("%s defined set %q[%d]: %w", typ, name, i, err)
		}
		out = append(out, entry)
	}
	return DefinedSet{Type: typ, Name: name, List: out}, nil
}

func validateDefinedSetEntry(typ DefinedSetType, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("entry must not be empty")
	}
	switch typ {
	case DefinedSetNeighbor:
		return validateNeighborSetEntry(s)
	case DefinedSetAsPath:
		return s, validateAsPathRegexp(s)
	case DefinedSetCommunity:
		return s, validateCommunityRegexp(s)
	case DefinedSetExtCommunity:
		return s, validateExtCommunityRegexp(s)
	case DefinedSetLargeCommunity:
		return s, validateLargeCommunityRegexp(s)
	default:
		return "", fmt.Errorf("unsupported defined set type %q", typ)
	}
}

func (d DefinedSet) Clone() DefinedSet {
	return DefinedSet{
		Type:     d.Type,
		Name:     d.Name,
		List:     slices.Clone(d.List),
		Prefixes: slices.Clone(d.Prefixes),
	}
}

func (p RoutePolicy) Normalize() (RoutePolicy, error) {
	return p.NormalizeWithOpaque(nil)
}

func (p RoutePolicy) NormalizeWithOpaque(extraFamilies []string) (RoutePolicy, error) {
	if err := ValidatePolicyIdentifier("policy", p.Name); err != nil {
		return RoutePolicy{}, err
	}
	seen := make(map[string]struct{}, len(p.Statements))
	stmts := make([]PolicyStatement, 0, len(p.Statements))
	for i, st := range p.Statements {
		norm, err := st.NormalizeWithOpaque(extraFamilies)
		if err != nil {
			return RoutePolicy{}, fmt.Errorf("policy %q statement[%d] (%q): %w", p.Name, i, st.Name, err)
		}
		if _, dup := seen[norm.Name]; dup {
			return RoutePolicy{}, fmt.Errorf("policy %q: duplicate statement name %q", p.Name, norm.Name)
		}
		seen[norm.Name] = struct{}{}
		stmts = append(stmts, norm)
	}
	return RoutePolicy{Name: p.Name, Statements: stmts}, nil
}

func (p RoutePolicy) ReferencedDefinedSets() []DefinedSetKey {
	seen := make(map[DefinedSetKey]struct{})
	var refs []DefinedSetKey
	add := func(typ DefinedSetType, ref *MatchSetRef) {
		if ref == nil || ref.Name == "" {
			return
		}
		k := DefinedSetKey{Type: typ, Name: ref.Name}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		refs = append(refs, k)
	}
	for _, st := range p.Statements {
		c := st.Conditions
		add(DefinedSetPrefix, c.PrefixSet)
		add(DefinedSetNeighbor, c.NeighborSet)
		add(DefinedSetAsPath, c.AsPathSet)
		add(DefinedSetCommunity, c.CommunitySet)
		add(DefinedSetExtCommunity, c.ExtCommunitySet)
		add(DefinedSetLargeCommunity, c.LargeCommunitySet)
	}
	return refs
}

func (p RoutePolicy) Clone() RoutePolicy {
	stmts := make([]PolicyStatement, len(p.Statements))
	for i, st := range p.Statements {
		stmts[i] = st.Clone()
	}
	return RoutePolicy{Name: p.Name, Statements: stmts}
}

func (s PolicyStatement) NormalizeWithOpaque(extraFamilies []string) (PolicyStatement, error) {
	if err := ValidatePolicyIdentifier("statement", s.Name); err != nil {
		return PolicyStatement{}, err
	}
	cond, err := s.Conditions.NormalizeWithOpaque(extraFamilies)
	if err != nil {
		return PolicyStatement{}, fmt.Errorf("conditions: %w", err)
	}
	act, err := s.Actions.Normalize()
	if err != nil {
		return PolicyStatement{}, fmt.Errorf("actions: %w", err)
	}
	return PolicyStatement{Name: s.Name, Conditions: cond, Actions: act}, nil
}

func (s PolicyStatement) Clone() PolicyStatement {
	return PolicyStatement{
		Name:       s.Name,
		Conditions: s.Conditions.Clone(),
		Actions:    s.Actions.Clone(),
	}
}

func (c PolicyConditions) NormalizeWithOpaque(extraFamilies []string) (PolicyConditions, error) {
	var out PolicyConditions
	var err error
	if out.PrefixSet, err = normalizeMatchSetRef("prefix_set", c.PrefixSet, true); err != nil {
		return PolicyConditions{}, err
	}
	if out.NeighborSet, err = normalizeMatchSetRef("neighbor_set", c.NeighborSet, true); err != nil {
		return PolicyConditions{}, err
	}
	if out.AsPathSet, err = normalizeMatchSetRef("as_path_set", c.AsPathSet, false); err != nil {
		return PolicyConditions{}, err
	}
	if out.CommunitySet, err = normalizeMatchSetRef("community_set", c.CommunitySet, false); err != nil {
		return PolicyConditions{}, err
	}
	if out.ExtCommunitySet, err = normalizeMatchSetRef("ext_community_set", c.ExtCommunitySet, false); err != nil {
		return PolicyConditions{}, err
	}
	if out.LargeCommunitySet, err = normalizeMatchSetRef("large_community_set", c.LargeCommunitySet, false); err != nil {
		return PolicyConditions{}, err
	}
	if c.AsPathLength != nil {
		op, err := ParseAsPathLengthOp(string(c.AsPathLength.Op))
		if err != nil {
			return PolicyConditions{}, err
		}
		out.AsPathLength = &AsPathLengthMatch{Op: op, Value: c.AsPathLength.Value}
	}
	if len(c.Families) > 0 {
		fams, err := normalizePolicyFamilies(c.Families, extraFamilies)
		if err != nil {
			return PolicyConditions{}, err
		}
		out.Families = fams
	}
	return out, nil
}

func normalizeMatchSetRef(field string, ref *MatchSetRef, restricted bool) (*MatchSetRef, error) {
	if ref == nil {
		return nil, nil
	}
	if err := ValidatePolicyIdentifier(field, ref.Name); err != nil {
		return nil, err
	}
	opt, err := ParseMatchSetOption(string(ref.Option))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if restricted && opt == MatchSetAll {
		return nil, fmt.Errorf("%s: match option \"all\" is not supported (want any|invert)", field)
	}
	return &MatchSetRef{Name: ref.Name, Option: opt}, nil
}

func normalizePolicyFamilies(in []Family, extraFamilies []string) ([]Family, error) {
	seen := make(map[Family]struct{}, len(in))
	out := make([]Family, 0, len(in))
	for _, f := range in {
		if !f.Valid() && !slices.Contains(extraFamilies, string(f)) {
			return nil, fmt.Errorf("unknown BGP family %q", f)
		}
		if _, dup := seen[f]; dup {
			return nil, fmt.Errorf("duplicate BGP family %q", f)
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out, nil
}

func (c PolicyConditions) Clone() PolicyConditions {
	return PolicyConditions{
		PrefixSet:         cloneMatchSetRef(c.PrefixSet),
		NeighborSet:       cloneMatchSetRef(c.NeighborSet),
		AsPathSet:         cloneMatchSetRef(c.AsPathSet),
		CommunitySet:      cloneMatchSetRef(c.CommunitySet),
		ExtCommunitySet:   cloneMatchSetRef(c.ExtCommunitySet),
		LargeCommunitySet: cloneMatchSetRef(c.LargeCommunitySet),
		AsPathLength:      cloneAsPathLength(c.AsPathLength),
		Families:          slices.Clone(c.Families),
	}
}

func (a PolicyActions) Normalize() (PolicyActions, error) {
	disp, err := ParseRouteDisposition(string(a.Disposition), true)
	if err != nil {
		return PolicyActions{}, err
	}
	out := PolicyActions{Disposition: disp}
	if a.LocalPref != nil {
		// GoBGP silently drops LocalPrefAction when Value == 0.
		if *a.LocalPref == 0 {
			return PolicyActions{}, errors.New("local_pref must be >= 1 (GoBGP treats 0 as unset)")
		}
		v := *a.LocalPref
		out.LocalPref = &v
	}
	if out.Med, err = normalizeMedAction(a.Med); err != nil {
		return PolicyActions{}, err
	}
	if out.AsPrepend, err = normalizeAsPrependAction(a.AsPrepend); err != nil {
		return PolicyActions{}, err
	}
	if out.Community, err = normalizeCommunityModAction("community", a.Community, validateStandardCommunityValue, validateCommunityRegexp); err != nil {
		return PolicyActions{}, err
	}
	if out.ExtCommunity, err = normalizeCommunityModAction("ext_community", a.ExtCommunity, validateExtCommunityValue, validateExtCommunityRegexp); err != nil {
		return PolicyActions{}, err
	}
	if out.LargeCommunity, err = normalizeCommunityModAction("large_community", a.LargeCommunity, validateLargeCommunityValue, validateLargeCommunityRegexp); err != nil {
		return PolicyActions{}, err
	}
	if out.NextHop, err = normalizePolicyNextHop(a.NextHop); err != nil {
		return PolicyActions{}, err
	}
	return out, nil
}

func normalizeMedAction(m *MedModAction) (*MedModAction, error) {
	if m == nil {
		return nil, nil
	}
	op, err := ParseMedModOp(string(m.Op))
	if err != nil {
		return nil, err
	}
	if op == MedModSet {
		if m.Value < 0 || m.Value > math.MaxUint32 {
			return nil, fmt.Errorf("med set value %d out of range (0..%d)", m.Value, uint32(math.MaxUint32))
		}
		return &MedModAction{Op: op, Value: m.Value}, nil
	}
	if m.Value == 0 || m.Value < -math.MaxUint32 || m.Value > math.MaxUint32 {
		return nil, fmt.Errorf("med add delta %d out of range (non-zero within -%d..%d)", m.Value, uint32(math.MaxUint32), uint32(math.MaxUint32))
	}
	return &MedModAction{Op: op, Value: m.Value}, nil
}

func normalizeAsPrependAction(p *AsPrependAction) (*AsPrependAction, error) {
	if p == nil {
		return nil, nil
	}
	if p.Repeat < 1 || p.Repeat > MaxAsPrependRepeat {
		return nil, fmt.Errorf("as_prepend repeat %d out of range (1..%d)", p.Repeat, MaxAsPrependRepeat)
	}
	return &AsPrependAction{ASN: p.ASN, Repeat: p.Repeat}, nil
}

func normalizeCommunityModAction(
	kind string,
	act *CommunityModAction,
	validateExact func(string) error,
	validateRegexp func(string) error,
) (*CommunityModAction, error) {
	if act == nil {
		return nil, nil
	}
	op, err := ParseCommunityModOp(string(act.Op))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", kind, err)
	}
	if len(act.Values) == 0 {
		return nil, fmt.Errorf("%s: values must not be empty", kind)
	}
	vals := make([]string, 0, len(act.Values))
	for i, raw := range act.Values {
		v := strings.TrimSpace(raw)
		if v == "" {
			return nil, fmt.Errorf("%s[%d]: value must not be empty", kind, i)
		}
		var verr error
		if op == CommunityModRemove {
			verr = validateRegexp(v)
		} else {
			verr = validateExact(v)
		}
		if verr != nil {
			return nil, fmt.Errorf("%s[%d]: %w", kind, i, verr)
		}
		vals = append(vals, v)
	}
	return &CommunityModAction{Op: op, Values: vals}, nil
}

func normalizePolicyNextHop(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.EqualFold(s, "self") {
		return "self", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("next_hop %q: must be empty, \"self\", or a valid IP address", raw)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("next_hop %q: IP zone is not supported", raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("next_hop %q: must be a unicast IP address", raw)
	}
	return addr.String(), nil
}

func (a PolicyActions) Clone() PolicyActions {
	out := PolicyActions{
		Disposition:    a.Disposition,
		Community:      cloneCommunityModAction(a.Community),
		ExtCommunity:   cloneCommunityModAction(a.ExtCommunity),
		LargeCommunity: cloneCommunityModAction(a.LargeCommunity),
		NextHop:        a.NextHop,
	}
	if a.LocalPref != nil {
		v := *a.LocalPref
		out.LocalPref = &v
	}
	if a.Med != nil {
		v := *a.Med
		out.Med = &v
	}
	if a.AsPrepend != nil {
		v := *a.AsPrepend
		out.AsPrepend = &v
	}
	return out
}

func (a PolicyAssignment) Normalize() (PolicyAssignment, error) {
	target, err := NormalizePolicyTarget(a.Target)
	if err != nil {
		return PolicyAssignment{}, err
	}
	dir, err := ParsePolicyDirection(string(a.Direction))
	if err != nil {
		return PolicyAssignment{}, err
	}
	defAct, err := ParseRouteDisposition(string(a.DefaultAction), false)
	if err != nil {
		return PolicyAssignment{}, fmt.Errorf("default_action: %w", err)
	}
	seen := make(map[string]struct{}, len(a.Policies))
	policies := make([]string, 0, len(a.Policies))
	for i, name := range a.Policies {
		if err := ValidatePolicyIdentifier("policy", name); err != nil {
			return PolicyAssignment{}, fmt.Errorf("policies[%d]: %w", i, err)
		}
		if _, dup := seen[name]; dup {
			return PolicyAssignment{}, fmt.Errorf("duplicate policy %q in assignment", name)
		}
		seen[name] = struct{}{}
		policies = append(policies, name)
	}
	return PolicyAssignment{
		Target:        target,
		Direction:     dir,
		Policies:      policies,
		DefaultAction: defAct,
	}, nil
}

func (a PolicyAssignment) Clone() PolicyAssignment {
	return PolicyAssignment{
		Target:        a.Target,
		Direction:     a.Direction,
		Policies:      slices.Clone(a.Policies),
		DefaultAction: a.DefaultAction,
	}
}

func cloneMatchSetRef(r *MatchSetRef) *MatchSetRef {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

func cloneAsPathLength(m *AsPathLengthMatch) *AsPathLengthMatch {
	if m == nil {
		return nil
	}
	cp := *m
	return &cp
}

func cloneCommunityModAction(a *CommunityModAction) *CommunityModAction {
	if a == nil {
		return nil
	}
	return &CommunityModAction{Op: a.Op, Values: slices.Clone(a.Values)}
}

var (
	wellKnownCommunities = map[string]struct{}{
		"internet":                   {},
		"planned-shut":               {},
		"accept-own":                 {},
		"route-filter-translated-v4": {},
		"route-filter-v4":            {},
		"route-filter-translated-v6": {},
		"route-filter-v6":            {},
		"llgr-stale":                 {},
		"no-llgr":                    {},
		"blackhole":                  {},
		"no-export":                  {},
		"no-advertise":               {},
		"no-export-subconfed":        {},
		"no-peer":                    {},
	}
	validEncapTunnels = map[string]struct{}{
		"l2tp3": {}, "gre": {}, "ip-in-ip": {}, "vxlan": {}, "nvgre": {},
		"mpls": {}, "mpls-in-gre": {}, "vxlan-gre": {}, "mpls-in-udp": {}, "geneve": {},
		"L2TPv3 over IP": {}, "GRE": {}, "IP in IP": {}, "VXLAN": {}, "NVGRE": {},
		"MPLS": {}, "MPLS in GRE": {}, "VXLAN GRE": {}, "MPLS in UDP": {}, "GENEVE": {},
	}
	reSingleAsPath    = regexp.MustCompile(`^[\^_]([0-9]+)[_$]$`)
	reCommunityExact  = regexp.MustCompile(`^(\d+):(\d+)$`)
	reCommunityRegexp = regexp.MustCompile(`^(\d+.)*\d+:\d+$`)
	reLargeCommExact  = regexp.MustCompile(`^\d+:\d+:\d+$`)
)

func validateNeighborSetEntry(s string) (string, error) {
	base, zone, hasZone := splitNeighborZone(s)
	if hasZone && zone == "" {
		return "", fmt.Errorf("invalid neighbor entry %q: empty zone", s)
	}
	var p netip.Prefix
	if strings.Contains(base, "/") {
		var err error
		p, err = netip.ParsePrefix(base)
		if err != nil {
			return "", fmt.Errorf("invalid neighbor entry %q: %w", s, err)
		}
		p = p.Masked()
	} else {
		addr, err := netip.ParseAddr(base)
		if err != nil {
			return "", fmt.Errorf("invalid neighbor entry %q: %w", s, err)
		}
		addr = addr.Unmap()
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if hasZone {
		if p.Addr().Is4() || p.Bits() < 10 || !p.Addr().IsLinkLocalUnicast() {
			return "", fmt.Errorf("zone on non-link-local neighbor entry %q", s)
		}
		return fmt.Sprintf("%s%%%s/%d", p.Addr(), zone, p.Bits()), nil
	}
	return p.String(), nil
}

func splitNeighborZone(s string) (base, zone string, hasZone bool) {
	addr, rest, ok := strings.Cut(s, "%")
	if !ok {
		return s, "", false
	}
	z, plen, hasLen := strings.Cut(rest, "/")
	if hasLen {
		return addr + "/" + plen, z, true
	}
	return addr, z, true
}

func validateAsPathRegexp(s string) error {
	if m := reSingleAsPath.FindStringSubmatch(s); len(m) == 2 {
		if _, err := strconv.ParseUint(m[1], 10, 32); err != nil {
			return fmt.Errorf("invalid ASN in as_path expression %q: %w", s, err)
		}
		return nil
	}
	expanded := strings.ReplaceAll(s, "_", asPathRegexpDelimiter)
	if _, err := regexp.Compile(expanded); err != nil {
		return fmt.Errorf("invalid as_path regexp %q: %w", s, err)
	}
	return nil
}

func validateStandardCommunityValue(s string) error {
	if _, err := strconv.ParseUint(s, 10, 32); err == nil {
		return nil
	}
	if m := reCommunityExact.FindStringSubmatch(s); len(m) == 3 {
		if _, err := strconv.ParseUint(m[1], 10, 16); err != nil {
			return fmt.Errorf("community %q: ASN out of 16-bit range", s)
		}
		if _, err := strconv.ParseUint(m[2], 10, 16); err != nil {
			return fmt.Errorf("community %q: local admin out of 16-bit range", s)
		}
		return nil
	}
	if _, ok := wellKnownCommunities[s]; ok {
		return nil
	}
	return fmt.Errorf("invalid community %q (want ASN:local, uint32, or well-known name)", s)
}

func validateCommunityRegexp(s string) error {
	if _, err := strconv.ParseUint(s, 10, 32); err == nil {
		return nil
	}
	if reCommunityRegexp.MatchString(s) {
		_, err := regexp.Compile("^" + s + "$")
		return err
	}
	norm := strings.ReplaceAll(strings.ToLower(s), "_", "-")
	if _, ok := wellKnownCommunities[norm]; ok {
		return nil
	}
	if _, err := regexp.Compile(s); err != nil {
		return fmt.Errorf("invalid community regexp %q: %w", s, err)
	}
	return nil
}

func validateExtCommunityValue(s string) error {
	if s == "valid" || s == "not-found" || s == "invalid" {
		return nil
	}
	prefix, val, ok := strings.Cut(s, ":")
	if !ok || val == "" {
		return fmt.Errorf("invalid ext_community %q (want (rt|soo|encap|lb):<value> | valid | not-found | invalid)", s)
	}
	switch strings.ToLower(prefix) {
	case "rt", "soo":
		if _, _, exact := ExactExtCommunityValue(s); exact {
			return nil
		}
		return validateExtCommunityAdminLocal(s, val)
	case "encap":
		if _, ok := validEncapTunnels[val]; !ok {
			return fmt.Errorf("invalid encap ext_community %q", s)
		}
		return nil
	case "lb":
		return validateLinkBandwidthValue(s, val)
	default:
		return fmt.Errorf("invalid ext_community subtype in %q (want rt|soo|encap|lb)", s)
	}
}

func validateExtCommunityAdminLocal(full, val string) error {
	idx := strings.LastIndexByte(val, ':')
	if idx <= 0 || idx == len(val)-1 {
		return fmt.Errorf("invalid ext_community %q: want <admin>:<local>", full)
	}
	admin, local := val[:idx], val[idx+1:]
	if addr, err := netip.ParseAddr(admin); err == nil && addr.Zone() == "" && !addr.Is4In6() {
		if addr.Is6() {
			canon := addr.String()
			if !isHexASCII(admin[0]) || !isHexASCII(admin[len(admin)-1]) ||
				!isHexASCII(canon[0]) || !isHexASCII(canon[len(canon)-1]) {
				return fmt.Errorf("invalid ext_community %q: IPv6 address must start and end with a hex digit", full)
			}
		}
		if _, err := strconv.ParseUint(local, 10, 16); err != nil {
			return fmt.Errorf("invalid ext_community %q: local admin must fit uint16", full)
		}
		return nil
	}
	if hi, lo, dotted := strings.Cut(admin, "."); dotted {
		if _, err := strconv.ParseUint(hi, 10, 16); err != nil {
			return fmt.Errorf("invalid ext_community %q: 4-octet ASN high half out of uint16 range", full)
		}
		if _, err := strconv.ParseUint(lo, 10, 16); err != nil {
			return fmt.Errorf("invalid ext_community %q: 4-octet ASN low half out of uint16 range", full)
		}
		if _, err := strconv.ParseUint(local, 10, 16); err != nil {
			return fmt.Errorf("invalid ext_community %q: local admin for 4-octet ASN must fit uint16", full)
		}
		return nil
	}
	if _, err := strconv.ParseUint(admin, 10, 16); err != nil {
		return fmt.Errorf("invalid ext_community %q: 2-octet ASN out of uint16 range (use dotted high.low:local for 4-octet ASNs)", full)
	}
	if _, err := strconv.ParseUint(local, 10, 32); err != nil {
		return fmt.Errorf("invalid ext_community %q: local admin must fit uint32", full)
	}
	return nil
}

func isHexASCII(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func validateLinkBandwidthValue(full, val string) error {
	asnStr, bwStr, ok := strings.Cut(val, ":")
	if !ok {
		return fmt.Errorf("invalid link-bandwidth ext_community %q (want lb:<asn>:<bw>)", full)
	}
	if _, err := strconv.ParseUint(asnStr, 10, 16); err != nil {
		return fmt.Errorf("invalid link-bandwidth ext_community %q: ASN must fit uint16", full)
	}
	if _, err := strconv.ParseUint(bwStr, 10, 32); err != nil {
		return fmt.Errorf("invalid link-bandwidth ext_community %q: bandwidth must fit uint32", full)
	}
	return nil
}

func validateExtCommunityRegexp(s string) error {
	prefix, rest, ok := strings.Cut(s, ":")
	if !ok || rest == "" {
		return fmt.Errorf("invalid ext_community regexp %q (want (rt|soo|encap|lb):<pattern>)", s)
	}
	switch strings.ToLower(prefix) {
	case "rt", "soo", "encap", "lb":
		return validateCommunityRegexp(rest)
	default:
		return fmt.Errorf("invalid ext_community subtype in %q (want rt|soo|encap|lb)", s)
	}
}

var (
	reDecimalNumber          = regexp.MustCompile(`^[0-9]+$`)
	reExtCommunityExactShape = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*:[0-9]+$`)
)

// ExactExtCommunityValue reports whether an rt: or soo: ext_community value
// names one value written as vinbero prints route targets (65000:100,
// 70000:100, 1.4464:100, 0.65000:100, 192.0.2.1:100), and returns its
// subtype as written and the parsed value.
//
// GoBGP reads a defined set entry or a removal value as a regular expression
// of the text it prints, which spells a 4-octet AS in the dotted form
// (1.4464:100) and has no 70000:100. The GoBGP adapter therefore sends such a
// value as the anchored, escaped text of that one value; anything else (a
// regular expression, an IPv6 address, an lb: or encap: value) goes to GoBGP
// as written.
func ExactExtCommunityValue(s string) (subtype string, id vpnid.ID, ok bool) {
	sub, val, found := strings.Cut(s, ":")
	if !found {
		return "", vpnid.ID{}, false
	}
	switch strings.ToLower(sub) {
	case "rt", "soo":
	default:
		return "", vpnid.ID{}, false
	}
	if !reExtCommunityExactShape.MatchString(val) || vpnid.ValidateRouteTarget(val) != nil {
		return "", vpnid.ID{}, false
	}
	id, err := vpnid.Parse(val)
	if err != nil {
		return "", vpnid.ID{}, false
	}
	return sub, id, true
}

// checkExtCommunityPatternMatchable refuses an rt: or soo: pattern that can
// match no route target, so that a set or a removal written with it does not
// silently do nothing. A pattern with the shape of one value that is not a
// valid one goes to GoBGP as the regular expression ^pattern$, in which a dot
// matches any character: rt:1.2.3:100 matches 10203:100, and only a pattern
// that no text GoBGP prints can match (rt:70000:70000, rt:065000:1,
// rt:1.4464:70000) is refused. A bare number is the 32-bit form GoBGP splits
// into a 2-octet AS and a value (70000 is 1:4464); one that does not fit 32
// bits matches nothing.
func checkExtCommunityPatternMatchable(s string) error {
	sub, val, found := strings.Cut(s, ":")
	if !found {
		return nil
	}
	switch strings.ToLower(sub) {
	case "rt", "soo":
	default:
		return nil
	}
	if reDecimalNumber.MatchString(val) {
		// GoBGP parses it with strconv.ParseUint, leading zeros and all.
		if _, err := strconv.ParseUint(val, 10, 32); err != nil {
			return fmt.Errorf("ext_community %q matches no route: %s does not fit 32 bits (want %s:<admin>:<value>)", s, val, sub)
		}
		return nil
	}
	if !reExtCommunityExactShape.MatchString(val) {
		return nil
	}
	err := vpnid.ValidateRouteTarget(val)
	if err == nil || wildcardShapeMatchesPrinted(val) {
		return nil
	}
	return fmt.Errorf("ext_community %q matches no route: %w", s, err)
}

// maxPrintedAdminLen is the length of the longest administrator GoBGP prints
// in a route target: 255.255.255.255.
const maxPrintedAdminLen = 15

// wildcardShapeMatchesPrinted reports whether ^val$, for a val of
// reExtCommunityExactShape, matches a text GoBGP prints an AS or IPv4 route
// target in: as:local, hi.lo:local or a.b.c.d:local, in decimal without
// leading zeros. Such a text has one colon, which only the colon of val can
// match, and each dot of val matches a digit or a dot.
func wildcardShapeMatchesPrinted(val string) bool {
	admin, local, _ := strings.Cut(val, ":")
	if len(admin) > maxPrintedAdminLen {
		return false
	}
	if wildcardDecimalFits(admin, 16) && canonicalDecimalFits(local, 32) {
		return true
	}
	if !canonicalDecimalFits(local, 16) {
		return false
	}
	return wildcardFieldsFit(admin, 2, 16) || wildcardFieldsFit(admin, 4, 8)
}

// wildcardFieldsFit reports whether s splits, at dots, into n fields that
// each match a decimal of the given size.
func wildcardFieldsFit(s string, n, bits int) bool {
	if n == 1 {
		return wildcardDecimalFits(s, bits)
	}
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '.' && wildcardDecimalFits(s[:i], bits) && wildcardFieldsFit(s[i+1:], n-1, bits) {
			return true
		}
	}
	return false
}

// wildcardDecimalFits reports whether some digits in place of the dots of s
// give a decimal without leading zeros that fits the given size. The smallest
// such decimal has a 1 in a leading dot and 0 in every other one.
func wildcardDecimalFits(s string, bits int) bool {
	b := []byte(s)
	for i := range b {
		if b[i] != '.' {
			continue
		}
		b[i] = '0'
		if i == 0 && len(b) > 1 {
			b[i] = '1'
		}
	}
	return canonicalDecimalFits(string(b), bits)
}

// canonicalDecimalFits reports whether s is a decimal without leading zeros
// that fits the given size, as GoBGP prints numbers.
func canonicalDecimalFits(s string, bits int) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	_, err := strconv.ParseUint(s, 10, bits)
	return err == nil
}

// CheckMatchable refuses an ext_community entry that can match no route
// (see checkExtCommunityPatternMatchable). Normalize accepts such an entry,
// so that one saved before vinbero refused it still loads; the API and the
// config file call CheckMatchable on what an operator writes.
func (d DefinedSet) CheckMatchable() error {
	if d.Type != DefinedSetExtCommunity {
		return nil
	}
	for i, e := range d.List {
		if err := checkExtCommunityPatternMatchable(e); err != nil {
			return fmt.Errorf("%s defined set %q[%d]: %w", d.Type, d.Name, i, err)
		}
	}
	return nil
}

// CheckMatchable refuses an ext_community removal value that can match no
// route, like DefinedSet.CheckMatchable.
func (p RoutePolicy) CheckMatchable() error {
	for _, st := range p.Statements {
		act := st.Actions.ExtCommunity
		if act == nil || act.Op != CommunityModRemove {
			continue
		}
		for i, v := range act.Values {
			if err := checkExtCommunityPatternMatchable(v); err != nil {
				return fmt.Errorf("policy %q statement %q: ext_community[%d]: %w", p.Name, st.Name, i, err)
			}
		}
	}
	return nil
}

func validateLargeCommunityValue(s string) error {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return fmt.Errorf("invalid large_community %q (want global:local1:local2)", s)
	}
	for _, p := range parts {
		if _, err := strconv.ParseUint(p, 10, 32); err != nil {
			return fmt.Errorf("invalid large_community %q: each field must fit uint32", s)
		}
	}
	return nil
}

func validateLargeCommunityRegexp(s string) error {
	if reLargeCommExact.MatchString(s) {
		return validateLargeCommunityValue(s)
	}
	if _, err := regexp.Compile(s); err != nil {
		return fmt.Errorf("invalid large_community regexp %q: %w", s, err)
	}
	return nil
}
