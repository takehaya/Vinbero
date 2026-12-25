// Package vrfbgp holds VRF <-> BGP route-target bindings. The RPC handler
// (pkg/server) and the BGP route applier (pkg/bgp/apply) share one
// Manager so a received route's route targets can be resolved to a VRF
// consistently.
package vrfbgp

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// ErrEmptyVRFName is returned by Bind when the binding has no VRF name.
var ErrEmptyVRFName = errors.New("vrfbgp: vrf_name must be non-empty")

// ErrBindingNotFound is returned by Unbind for an unknown VRF.
var ErrBindingNotFound = errors.New("vrfbgp: binding not found")

// Direction is the bitmask used to express the direction(s) a route target
// applies in. "both" is expressed by OR'ing import and export so a single
// helper can check either direction.
type Direction uint8

const (
	DirectionImport Direction = 1 << iota
	DirectionExport
)

// DirectionBoth is the bitmask for the "both" direction shorthand.
const DirectionBoth = DirectionImport | DirectionExport

// Has reports whether d covers want (i.e. the want bit is set).
func (d Direction) Has(want Direction) bool { return d&want == want }

// String renders d as the canonical operator-facing string ("import" /
// "export" / "both"). A zero bitmask renders as "invalid" so a stray
// Direction(0) -- which today should never appear in storage -- cannot
// silently round-trip through ParseDirection("") (= DirectionBoth) and
// masquerade as a both-direction RT. Any other non-canonical bitmask also
// renders as "invalid" for the same reason.
func (d Direction) String() string {
	switch d {
	case DirectionImport:
		return "import"
	case DirectionExport:
		return "export"
	case DirectionBoth:
		return "both"
	default:
		return "invalid"
	}
}

// ParseDirection maps a wire/YAML direction string to the bitmask. Empty and
// "both" both yield DirectionBoth (RFC 4364 §4.3 ergonomic). Unknown strings
// return an error so callers can surface InvalidArgument at the boundary.
func ParseDirection(s string) (Direction, error) {
	switch strings.ToLower(s) {
	case "", "both":
		return DirectionBoth, nil
	case "import":
		return DirectionImport, nil
	case "export":
		return DirectionExport, nil
	default:
		return 0, fmt.Errorf("invalid direction %q (want import/export/both)", s)
	}
}

// rtBindableFamilies are the families a VRF binding may declare. It excludes
// FamilyIPv6Unicast (underlay, not RT-bound) and FamilySRPolicyIPv6 (SAFI 73).
var rtBindableFamilies = []bgp.Family{
	bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyEVPN,
	bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6,
}

// ValidateRouteTarget rejects RT strings the BGP layer cannot encode, so one
// that could never match a route is refused where the operator wrote it. The
// forms are those of vpnid.Parse, without leading zeros. An accepted RT may
// still not be in the canonical form bindings hold: Normalize puts it there,
// and a caller that compares it first has to use
// vpnid.CanonicalRouteTarget.
func ValidateRouteTarget(rt string) error {
	if rt == "" {
		return fmt.Errorf("route_target is required")
	}
	if err := vpnid.ValidateRouteTarget(rt); err != nil {
		return fmt.Errorf("route_target %w", err)
	}
	return nil
}

// ValidateRD rejects an RD the BGP layer cannot encode. An empty one is a
// receive-only binding. Leading zeros are accepted, and Normalize drops them.
func ValidateRD(rd string) error {
	if rd == "" {
		return nil
	}
	if _, err := vpnid.Parse(rd); err != nil {
		return fmt.Errorf("rd %w", err)
	}
	return nil
}

// ValidateFamily reports whether fam may appear in a binding's Families map.
// Returns an error naming the typo so callers can surface InvalidArgument.
func ValidateFamily(fam string) error {
	if slices.Contains(rtBindableFamilies, bgp.Family(fam)) {
		return nil
	}
	if spec, ok := bgp.LookupOpaqueFamily(bgp.Family(fam)); ok && spec.HasRD {
		return nil
	}
	return fmt.Errorf("unknown family %q (want vpnv4/vpnv6/evpn/mup_ipv4/mup_ipv6 or a registered RD-bearing opaque family)", fam)
}

// ParseMUPGTP4SourcePrefix parses and validates a binding's GTP4 downlink
// source prefix (RFC 9433 §6.6). The prefix must be IPv6-native and /96 or
// shorter so the 32-bit IPv4 anchor fits right after the prefix bits, and it
// requires the binding's rd to be set: a received MUP route resolves its
// binding (and so this prefix) by RD, so a prefix on an RD-less binding
// could never take effect. Empty input returns the zero Prefix (embedding
// off). The result is Masked() so two spellings of the same prefix compare
// equal downstream (the applier and the change-detection predicate compare
// Prefix values directly). Shared by the YAML config loader and the RPC
// boundary so the constraints cannot drift.
func ParseMUPGTP4SourcePrefix(s, rd string) (netip.Prefix, error) {
	if s == "" {
		return netip.Prefix{}, nil
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("mup_gtp4_source_prefix %q: %w", s, err)
	}
	if !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("mup_gtp4_source_prefix %q: must be an IPv6 prefix", s)
	}
	if pfx.Bits() > 96 {
		return netip.Prefix{}, fmt.Errorf("mup_gtp4_source_prefix %q: prefix length %d leaves no room for the 32-bit IPv4 anchor (max /96)", s, pfx.Bits())
	}
	if rd == "" {
		return netip.Prefix{}, fmt.Errorf("mup_gtp4_source_prefix requires rd (MUP routes resolve the binding by RD)")
	}
	return pfx.Masked(), nil
}

// RouteTarget is one route-target entry under one address family.
type RouteTarget struct {
	RT        string
	Direction Direction
}

// FamilyPolicy is one address family's route-target policy under a binding.
// RouteTargets retains the order entries were registered in (matching the
// config input order) so tests can pin a deterministic listing.
type FamilyPolicy struct {
	RouteTargets []RouteTarget
}

// Binding is one VRF's BGP route-target policy.
//
// A Binding the Manager hands out (Get, List, BindingByRD, the snapshot
// SaveBindings receives) shares its Families map and slices with the stored
// one, so it is read-only: a caller that edits it copies it first, as
// pkg/server's cloneBinding does, and stores the result with Bind. An edit in
// place would change the stored binding without the lock and without the
// route lookups' index (bindingIndex) seeing it.
type Binding struct {
	VRFName string
	// VRFID is the vrf_id of the VRF object VRFName names, set by Bind and
	// Restore when they ensure that object; it is not saved with the
	// binding (the VRF state holds it). The SIDs auto-advertise installs
	// for the binding name the VRF by it (sidhold.VRFRef), so a VRF made
	// again under the same name is another VRF. A VRF cannot be deleted
	// while a binding names it, so the id stays right while the binding is
	// held. VRFSaved says the id was on disk when the binding was handed out;
	// a SID installed for an unsaved id is sidhold.Unknown. Only StampSaved
	// sets it.
	VRFID    uint32
	VRFSaved bool
	// RD is the route distinguisher this VRF advertises its local prefixes
	// under (RFC 4364). It is empty for receive-only bindings; the auto
	// advertise path (pkg/bgp/export) requires it to be non-empty before it
	// will export a prefix, so a binding without an RD simply never exports.
	RD string
	// ImportRTs / ExportRTs are the legacy flat route-target lists, kept for
	// backward compatibility with the L3VPN-only callers in pkg/bgp/export
	// and existing YAML configs. Normalize keeps them in sync with Families:
	// new callers should set Families and read via *ForFamily helpers, but
	// these fields stay populated so the exporter and the legacy MatchImport
	// helpers keep working through the migration.
	ImportRTs []string
	ExportRTs []string
	// Redistribute lists the route protocols ("connected" / "static") whose
	// VRF-local prefixes the auto-advertise path (pkg/bgp/export) exports.
	// Empty means the binding is receive-only.
	Redistribute []string
	// MaxPrefixes caps how many prefixes the auto-advertise path originates for
	// this VRF (0 = unlimited). It bounds the blast radius of a misbehaving or
	// hostile VRF-route writer flooding the VPN.
	MaxPrefixes    uint32
	DefaultLocator string
	// Families is the primary AF -> per-family RT policy map. Normalize
	// derives it from the legacy ImportRTs / ExportRTs when callers do not
	// set it explicitly (L3VPN families only; EVPN and MUP policies must be
	// declared family-scoped).
	Families map[bgp.Family]FamilyPolicy
	// MupGTP4SourcePrefix turns on RFC 9433 §6.6 source-address embedding
	// for GTP4 downlink (T1ST) installs received under this binding's RD:
	// the downlink outer IPv6 source becomes this prefix with the session's
	// UPF IPv4 anchor embedded right after the prefix bits. The zero Prefix
	// means off. Always IPv6-native, /96 or shorter, and Masked(); parse
	// operator input through ParseMUPGTP4SourcePrefix before storing. It is
	// a comparable value so binding snapshots copy and compare it as-is.
	MupGTP4SourcePrefix netip.Prefix
	// EndpointBehavior selects the SRv6 endpoint behavior the auto-advertise
	// path (pkg/bgp/export) signals for this VRF's local prefixes. Zero is
	// the built-in pair: End.DT4 for VPNv4 and End.DT6 for VPNv6, on service
	// SIDs the exporter mints from DefaultLocator. A non-zero value is a
	// codepoint a control-plane plugin claims: the prefixes are advertised
	// with that codepoint and the local SID the claiming plugin holds for
	// decapsulation into this VRF, and only while it holds one. Parse
	// operator input through ParseEndpointBehavior before storing.
	EndpointBehavior uint16
	// EVPNRT5 controls EVPN Route Type 5 (IP Prefix) auto-advertisement for
	// this VRF's local prefixes.
	EVPNRT5 EVPNRT5Config
}

// EVPNRT5Config controls EVPN Route Type 5 (IP Prefix) auto-advertisement
// for a VRF binding.
type EVPNRT5Config struct {
	Enabled   bool
	UseDT46   bool
	RouterMAC string
}

// ParseEVPNRT5Config validates and normalizes an EVPN RT5 configuration.
func ParseEVPNRT5Config(cfg EVPNRT5Config) (EVPNRT5Config, error) {
	if cfg.RouterMAC == "" {
		return cfg, nil
	}
	hw, err := net.ParseMAC(cfg.RouterMAC)
	if err != nil || len(hw) != 6 {
		return EVPNRT5Config{}, fmt.Errorf("evpn_rt5.router_mac %q: must be a 48-bit MAC address", cfg.RouterMAC)
	}
	cfg.RouterMAC = hw.String()
	return cfg, nil
}

// A binding's non-zero endpoint_behavior lies in
// [MinClaimedEndpointBehavior, MaxClaimedEndpointBehavior]: the Private Use
// block of the SRv6 Endpoint Behaviors registry (0x8000-0x87FF, RFC 8986
// 10.2.1) and the reserved block above it. The assigned codepoints below
// are the ones Vinbero implements itself or may come to, and 0xFFFF is
// Opaque (RFC 8986 10.2.1), which names no behavior a receiver could act on.
const (
	MinClaimedEndpointBehavior = 0x8000
	MaxClaimedEndpointBehavior = 0xFFFE
)

// ParseEndpointBehavior validates a binding's endpoint_behavior as it comes
// from the config file, the API or the state file. Zero keeps the built-in
// End.DT4 / End.DT6 advertisement. Shared by every boundary so the accepted
// range cannot drift between them.
func ParseEndpointBehavior(v uint32) (uint16, error) {
	if v == 0 {
		return 0, nil
	}
	if v < MinClaimedEndpointBehavior || v > MaxClaimedEndpointBehavior {
		return 0, fmt.Errorf("endpoint_behavior %#x: must be 0 (built-in End.DT4/End.DT6) or a plugin's codepoint in %#x-%#x",
			v, MinClaimedEndpointBehavior, MaxClaimedEndpointBehavior)
	}
	return uint16(v), nil
}

// Normalize returns a copy of b with Families and the legacy ImportRTs /
// ExportRTs reconciled. When Families is nil the legacy lists are expanded
// into the L3VPN families. Otherwise — including a non-nil empty map, which
// is how RemoveFamily / RemoveRouteTarget signal "the caller has emptied
// this binding" — Families is the source of truth and the legacy lists are
// synthesized from it. The nil-vs-empty distinction keeps RemoveFamily from
// being silently undone by a stale legacy list.
//
// Families is deep-copied (canonical) before synthesis so Manager.Bind never stores a
// map that aliases the caller's input.
//
// The RD and the route targets come out in the canonical form of vpnid.ID,
// the one received routes are decoded into: 1.4464:100 is stored as
// 70000:100. One the config file and the API refuse is kept as it is; it can
// only come from a state file an earlier version wrote.
func (b Binding) Normalize() Binding {
	out := b.canonical()
	if out.Families == nil {
		out.Families = legacyToFamilies(out.ImportRTs, out.ExportRTs)
		return out
	}
	out.ImportRTs, out.ExportRTs = familiesToLegacy(out.Families)
	return out
}

// canonical returns b with its RD and route targets in canonical form. Two
// spellings of one route target become one entry with both directions. The
// result shares no map or slice backing array with b.
func (b Binding) canonical() Binding {
	b.RD = vpnid.Canonical(b.RD)
	b.Redistribute = slices.Clone(b.Redistribute)
	b.ImportRTs = canonicalRTs(b.ImportRTs)
	b.ExportRTs = canonicalRTs(b.ExportRTs)
	if b.Families == nil {
		return b
	}
	fams := make(map[bgp.Family]FamilyPolicy, len(b.Families))
	for fam, fp := range b.Families {
		rts := slices.Clone(fp.RouteTargets)
		for i := range rts {
			rts[i].RT = vpnid.CanonicalRouteTarget(rts[i].RT)
		}
		fams[fam] = FamilyPolicy{RouteTargets: DedupeRouteTargets(rts)}
	}
	b.Families = fams
	return b
}

func canonicalRTs(rts []string) []string {
	var out []string
	for _, rt := range rts {
		if rt = vpnid.CanonicalRouteTarget(rt); !slices.Contains(out, rt) {
			out = append(out, rt)
		}
	}
	return out
}

// LegacyFamilies returns the families the flat ImportRTs / ExportRTs lists
// stand for.
func LegacyFamilies() []bgp.Family {
	return []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6}
}

// CheckLegacyRTs refuses a binding whose flat ImportRTs / ExportRTs say
// something Families does not: Normalize lets Families win, so those route
// targets would be dropped without a word. A binding read from the server
// carries both forms, so the lists are accepted when they match its Families,
// and when they are still those of stored, the binding being replaced, whose
// Families the caller edited.
func (b Binding) CheckLegacyRTs(stored Binding) error {
	if b.Families == nil || (len(b.ImportRTs) == 0 && len(b.ExportRTs) == 0) {
		return nil
	}
	importRTs, exportRTs := familiesToLegacy(b.Families)
	if sameRTSet(b.ImportRTs, importRTs) && sameRTSet(b.ExportRTs, exportRTs) {
		return nil
	}
	if sameRTSet(b.ImportRTs, stored.ImportRTs) && sameRTSet(b.ExportRTs, stored.ExportRTs) {
		return nil
	}
	return fmt.Errorf("vrf binding %q: families and import_rts/export_rts disagree; declare every route target under families and leave import_rts/export_rts empty", b.VRFName)
}

// sameRTSet reports whether a and b name the same route targets, in any order
// and spelling (e.g. 1.4464:100 and 70000:100).
func sameRTSet(a, b []string) bool {
	canon := func(in []string) []string {
		out := make([]string, len(in))
		for i, rt := range in {
			out[i] = vpnid.CanonicalRouteTarget(rt)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(canon(a), canon(b))
}

// legacyToFamilies expands the flat ImportRTs / ExportRTs into a Families
// map covering the L3VPN families (vpnv4 + vpnv6). EVPN has no legacy form:
// it needs a bridge domain, which only the VRF's bridge facet provides, so
// an EVPN policy must be declared family-scoped (Families / "evpn:"-prefixed
// RTs). MUP likewise has no representation in the legacy form, so legacy
// bindings never carry a mup_ipv* family (default-allow stays in effect for
// MUP).
func legacyToFamilies(importRTs, exportRTs []string) map[bgp.Family]FamilyPolicy {
	if len(importRTs) == 0 && len(exportRTs) == 0 {
		return nil
	}
	families := LegacyFamilies()
	out := make(map[bgp.Family]FamilyPolicy, len(families))
	for _, fam := range families {
		out[fam] = FamilyPolicy{RouteTargets: mergeLegacyRTs(importRTs, exportRTs)}
	}
	return out
}

// mergeLegacyRTs merges importRTs and exportRTs into a single RouteTarget list
// with the direction bitmask reflecting which list the RT appeared in. An RT
// in both becomes DirectionBoth so a single Has check answers either direction.
func mergeLegacyRTs(importRTs, exportRTs []string) []RouteTarget {
	idx := make(map[string]int) // rt -> position in out
	out := make([]RouteTarget, 0, len(importRTs)+len(exportRTs))
	add := func(rt string, d Direction) {
		if i, ok := idx[rt]; ok {
			out[i].Direction |= d
			return
		}
		idx[rt] = len(out)
		out = append(out, RouteTarget{RT: rt, Direction: d})
	}
	for _, rt := range importRTs {
		add(rt, DirectionImport)
	}
	for _, rt := range exportRTs {
		add(rt, DirectionExport)
	}
	return out
}

// DedupeRouteTargets collapses entries that share the same RT string into one,
// OR-ing their Direction bitmasks. First-seen order is preserved so a caller
// that fed an operator-supplied list keeps the deterministic ordering
// consumers (ListRouteTargets, exporter origination) rely on. AddRouteTarget
// is the runtime-mutation entry point for idempotent OR-direction adds; this
// helper applies the same invariant at the wire / config boundary so two RT
// "65000:1" entries with directions "import" and "export" do not survive as
// separate items only to mislead a comparison of two lists or to
// double-emit the same extended community on the wire.
func DedupeRouteTargets(in []RouteTarget) []RouteTarget {
	if len(in) <= 1 {
		return in
	}
	idx := make(map[string]int, len(in))
	out := make([]RouteTarget, 0, len(in))
	for _, rt := range in {
		if i, ok := idx[rt.RT]; ok {
			out[i].Direction |= rt.Direction
			continue
		}
		idx[rt.RT] = len(out)
		out = append(out, rt)
	}
	return out
}

// familiesToLegacy synthesizes the flat ImportRTs / ExportRTs lists from
// Families. An RT that appears in any family with the given direction is
// included once. Order is canonical family order then per-RT insertion
// order inside the family so the resulting lists are deterministic.
func familiesToLegacy(families map[bgp.Family]FamilyPolicy) ([]string, []string) {
	var importRTs, exportRTs []string
	appendUnique := func(list *[]string, rt string) {
		if !slices.Contains(*list, rt) {
			*list = append(*list, rt)
		}
	}
	for _, fam := range CanonicalFamilyOrder(families) {
		for _, rt := range families[fam].RouteTargets {
			if rt.Direction.Has(DirectionImport) {
				appendUnique(&importRTs, rt.RT)
			}
			if rt.Direction.Has(DirectionExport) {
				appendUnique(&exportRTs, rt.RT)
			}
		}
	}
	return importRTs, exportRTs
}

// CanonicalFamilyOrder returns the families in a fixed canonical order
// (rtBindableFamilies first, then unknown families lexicographically) so
// map iteration order does not leak into derived legacy lists or
// VrfBgpList responses.
func CanonicalFamilyOrder(families map[bgp.Family]FamilyPolicy) []bgp.Family {
	out := make([]bgp.Family, 0, len(families))
	for _, fam := range rtBindableFamilies {
		if _, ok := families[fam]; ok {
			out = append(out, fam)
		}
	}
	var extras []bgp.Family
	for fam := range families {
		if !slices.Contains(rtBindableFamilies, fam) {
			extras = append(extras, fam)
		}
	}
	slices.SortFunc(extras, func(a, b bgp.Family) int { return cmp.Compare(a, b) })
	return append(out, extras...)
}

// Manager holds VRF<->RT bindings (the BGP-policy facet of a VRF). It owns a
// vrf.Manager (the first-class VRF object: identity, vrf_id, ingress
// membership) and Ensures a VRF exists for every bound VRF name so the BGP
// facet always references a VRF with a stable id. Safe for concurrent use.
type Manager struct {
	mu       sync.RWMutex
	bindings map[string]Binding
	// index keys bindings by import route target and RD (bindingIndex).
	index bindingIndex
	// gen counts the writes to bindings, under mu. evpnL3 caches how many
	// bindings import EVPN L3 routes (evpnL3DefaultAllowLocked) with the gen
	// and the vrf.Manager.ShapeGen it was counted at.
	gen    uint64
	evpnL3 atomic.Pointer[evpnL3Count]
	// evpnKey is the ImportFilterKey of FamilyEVPN last reported to (or,
	// with evpnKeyKnown false, not yet taken for) the import filter hook, so
	// that a change of VRF facets between two reports is reported as well
	// (VRFFacetsChanged). Guarded by mu.
	evpnKey      string
	evpnKeyKnown bool
	vrf          *vrf.Manager
	// onImportFilterChange, set once before use and read under mu, is told
	// about every Bind or Unbind that changed a family's ImportFilterKey.
	onImportFilterChange func([]ImportFilterChange)
	// store receives the bindings made over the API (SetStore); nil saves
	// nothing. saveMu spans a snapshot and its write, so an older snapshot
	// cannot overwrite a newer one.
	store  BindingStore
	saveMu sync.Mutex
	// configDeclared are the VRF names the config file binds
	// (SetConfigDeclared); their bindings are never saved. restored are the
	// bindings Restore brought back from the state file. Both are set at
	// boot and guarded by mu.
	configDeclared map[string]struct{}
	restored       map[string]struct{}
}

// ImportFilterChange reports that one Bind or Unbind changed the
// ImportFilterKey of Family from Before to After.
type ImportFilterChange struct {
	Family        bgp.Family
	Before, After string
}

// ImportFilterDefaultAllow is the ImportFilterKey of a family no binding
// declares: every received route of it is accepted.
const ImportFilterDefaultAllow = "allow"

// NewManager returns an empty Manager with a fresh vrf.Manager.
func NewManager() *Manager {
	return &Manager{
		bindings:       make(map[string]Binding),
		index:          newBindingIndex(),
		vrf:            vrf.NewManager(),
		configDeclared: make(map[string]struct{}),
		restored:       make(map[string]struct{}),
	}
}

// VRF returns the first-class VRF manager this binding manager attaches to.
// The VRF object owns the data-plane vrf_id and ingress membership; the BGP
// binding is a facet referencing a VRF by name.
func (m *Manager) VRF() *vrf.Manager { return m.vrf }

// Bind registers (or replaces) the binding for b.VRFName and Ensures the VRF
// object exists (allocating its vrf_id). The binding is normalized so the new
// (Families) and legacy (ImportRTs / ExportRTs) surfaces stay consistent.
//
// Ensure runs BEFORE the binding is published: a concurrent route apply that
// resolves an RT to this VRF (MatchImportForFamily -> IDForName) must never see
// the binding without its vrf_id, or a T2ST would briefly install under the
// global VRF (id 0). The two locks are independent (Ensure takes vrf.Manager's,
// not held here), so ordering them this way is free of deadlock.
func (m *Manager) Bind(b Binding) error {
	if b.VRFName == "" {
		return ErrEmptyVRFName
	}
	if _, err := ParseEndpointBehavior(uint32(b.EndpointBehavior)); err != nil {
		return err
	}
	evpnRT5, err := ParseEVPNRT5Config(b.EVPNRT5)
	if err != nil {
		return err
	}
	if b.EndpointBehavior != 0 && evpnRT5.Enabled {
		return fmt.Errorf("vrfbgp: vrf %q: evpn_rt5.enabled cannot be combined with endpoint_behavior (claimed SID)", b.VRFName)
	}
	b.EVPNRT5 = evpnRT5
	// VRF identity is independent of the binding's lifetime.
	v, err := m.vrf.Ensure(b.VRFName)
	if err != nil {
		return err
	}
	b.VRFID = v.ID
	// A caller that saves the binding (SaveWith) saves the VRF state before
	// Bind, so this finds nothing to write. For a binding that is not saved
	// (one the config file declares) an id that could not be saved stays
	// pending for the next successful save.
	m.vrf.TrySave()
	b = b.Normalize()
	m.mu.Lock()
	prev := m.bindings[b.VRFName]
	m.mutateLocked(func() { m.putLocked(b) }, prev, b)
	return nil
}

// Unbind removes the binding for vrfName. The VRF object itself is left intact
// (it may still hold ingress ACs or be referenced elsewhere); deleting a VRF
// is an explicit VrfService / config operation.
func (m *Manager) Unbind(vrfName string) error {
	m.mu.Lock()
	prev, ok := m.bindings[vrfName]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrBindingNotFound, vrfName)
	}
	m.mutateLocked(func() { m.deleteLocked(vrfName) }, prev)
	return nil
}

// SetImportFilterHook installs fn, called after every Bind or Unbind that
// changed the ImportFilterKey of some family, with each change. Every
// mutation is compared on its own, under the lock, so a change that a later
// call undoes is still reported. fn runs on the mutating goroutine after the
// lock is released and must not block. Set it once, before the manager is
// shared.
func (m *Manager) SetImportFilterHook(fn func([]ImportFilterChange)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onImportFilterChange = fn
	m.evpnKeyKnown = false
}

// VRFFacetsChanged tells the manager that VRF facets or ACs may have
// changed: a bridge, device or IRB facet, or a VRF's first or last AC. They
// decide which VRFs import EVPN L3 routes, so the EVPN import filter key can
// change with no Bind or Unbind. When it did since the last report, the
// import filter hook is told, as for a binding change. The caller is the
// VRF service after each such change.
func (m *Manager) VRFFacetsChanged() {
	m.mu.Lock()
	hook := m.onImportFilterChange
	if hook == nil {
		m.mu.Unlock()
		return
	}
	before, known := m.evpnKey, m.evpnKeyKnown
	after := m.evpnImportFilterKeyLocked()
	m.evpnKey, m.evpnKeyKnown = after, true
	m.mu.Unlock()
	if known && after != before {
		hook([]ImportFilterChange{{Family: bgp.FamilyEVPN, Before: before, After: after}})
	}
}

// mutateLocked applies mutate, which may only change the families declared
// by the affected bindings, and reports the import filter changes it caused.
// The caller holds m.mu for writing; mutateLocked releases it.
func (m *Manager) mutateLocked(mutate func(), affected ...Binding) {
	hook := m.onImportFilterChange
	if hook == nil {
		mutate()
		m.mu.Unlock()
		return
	}
	var families []bgp.Family
	for _, b := range affected {
		for fam := range b.Families {
			if !slices.Contains(families, fam) {
				families = append(families, fam)
			}
			// The vpnv4 / vpnv6 import RTs of an IRB L3 VRF also place
			// EVPN host routes (irbHostRouteImportersLocked).
			if (fam == bgp.FamilyVPNv4 || fam == bgp.FamilyVPNv6) && !slices.Contains(families, bgp.FamilyEVPN) {
				families = append(families, bgp.FamilyEVPN)
			}
		}
	}
	slices.Sort(families)
	before := make([]string, len(families))
	for i, fam := range families {
		before[i] = m.importFilterKeyLocked(fam)
		if fam == bgp.FamilyEVPN && m.evpnKeyKnown {
			// What changed with the VRF facets since the last report.
			before[i] = m.evpnKey
		}
	}
	mutate()
	var changes []ImportFilterChange
	for i, fam := range families {
		after := m.importFilterKeyLocked(fam)
		if fam == bgp.FamilyEVPN {
			m.evpnKey, m.evpnKeyKnown = after, true
		}
		if after != before[i] {
			changes = append(changes, ImportFilterChange{Family: fam, Before: before[i], After: after})
		}
	}
	m.mu.Unlock()
	if len(changes) > 0 {
		hook(changes)
	}
}

// Get returns the binding for vrfName and ok=false if none is registered.
func (m *Manager) Get(vrfName string) (Binding, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.bindings[vrfName]
	return m.StampSaved(b), ok
}

// StampSaved returns b with VRFSaved set to vrf.Manager.Saved(b.VRFID), the
// VRF state on disk now. It is the one place VRFSaved is set
// (TestVRFSavedHasOneStampingSite), every accessor handing a binding out
// calls it, and Saved alone decides about any id, the global VRF's 0
// included. It takes the VRF manager's read lock, which
// may nest under m.mu, as elsewhere.
func (m *Manager) StampSaved(b Binding) Binding {
	b.VRFSaved = m.vrf.Saved(b.VRFID)
	return b
}

// BindingByRD returns the binding whose RD matches rd, used by the MUP
// advertise path and EVPN auto-advertise to resolve a route's RD back to
// its binding. rd is compared as it is, in the canonical form received routes
// have; a caller with an RD an operator wrote passes vpnid.Canonical of it.
// The RD of a received route is not parsed again, because one of a type
// vinbero does not know prints in a form that could read as another RD. An ambiguous RD returns ok=false: refusing to guess is safer
// than originating with a map-iteration-order-dependent VRF/RD/RT.
func (m *Manager) BindingByRD(rd string) (Binding, bool) {
	if rd == "" {
		return Binding{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := m.index.byRD[rd]
	if len(names) != 1 {
		return Binding{}, false
	}
	for name := range names {
		return m.StampSaved(m.bindings[name]), true
	}
	return Binding{}, false
}

// List returns a snapshot of every binding.
func (m *Manager) List() []Binding {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Binding, 0, len(m.bindings))
	for _, b := range m.bindings {
		out = append(out, m.StampSaved(b))
	}
	return out
}

// MatchImportForFamily returns the binding whose Families[fam] contains an
// import-direction route target that overlaps rts. For FamilyEVPN it also
// resolves the matched VRF's bridge facet and returns its bd_id -- the facet
// is the bridge domain's single source; L3VPN / MUP callers ignore bdID.
// ok=false means no binding accepts this route under fam.
//
// EVPN install always needs a bridge domain, so a binding whose VRF has no
// bridge facet is skipped for FamilyEVPN (fail-closed) -- otherwise it could
// win the deterministic-name selection ahead of a facet-backed one and
// silently drop a valid RT2/RT3.
//
// When several bindings import the same RT the lowest VRF name wins: the
// match must be deterministic, not map-iteration order, because the MUP
// uplink instance a T2ST installs under follows the matched binding and a
// flapping match would re-key the session's F-TEID entry on every
// reconcile. This sits on the per-route apply path, so it visits only the
// bindings the index (bindingIndex) has under one of rts, not every
// binding, and the facet lookup runs only for a binding that improves the
// current minimum, though a later smaller name can still supersede an
// already-resolved candidate. A binding that imports several of rts is
// still looked at once: one found without a bridge is not looked up again.
// The lookup takes vrf.Manager's read lock nested inside m.mu; vrf.Manager
// never calls back into this package, so the order cannot invert.
func (m *Manager) MatchImportForFamily(rts []string, fam bgp.Family) (vrfName string, bdID uint16, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var noBridge map[string]struct{}
	m.importersLocked(rts, fam, func(name string) {
		if ok && name >= vrfName {
			return
		}
		var facetBD uint16
		if fam == bgp.FamilyEVPN {
			if _, seen := noBridge[name]; seen {
				return
			}
			var hasBridge bool
			facetBD, hasBridge = m.resolveEVPNBridgeLocked(name)
			if !hasBridge {
				if noBridge == nil {
					noBridge = make(map[string]struct{})
				}
				noBridge[name] = struct{}{}
				return
			}
		}
		vrfName, bdID, ok = name, facetBD, true
	})
	return vrfName, bdID, ok
}

func (m *Manager) resolveEVPNBridgeLocked(vrfName string) (uint16, bool) {
	return m.vrf.BridgeBdID(vrfName)
}

// ExportRTsForFamily returns the export-direction route targets declared
// under fam, in registration order. Per-AF lookup keeps cross-family RTs
// (a vpnv4 RT) off another family's advertisement (an EVPN RT2/RT3), which
// the legacy ImportRTs / ExportRTs flat union would mix. Returns nil when
// the binding has no entry for fam or no RT has the export bit set.
func (b Binding) ExportRTsForFamily(fam bgp.Family) []string {
	fp, has := b.Families[fam]
	if !has {
		return nil
	}
	out := make([]string, 0, len(fp.RouteTargets))
	for _, rt := range fp.RouteTargets {
		if rt.Direction.Has(DirectionExport) {
			out = append(out, rt.RT)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ExportRTsForFamily returns the export-direction route targets of vrfName
// under fam. An unknown VRF, or one with no entry for fam, returns nil.
func (m *Manager) ExportRTsForFamily(vrfName string, fam bgp.Family) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.bindings[vrfName]
	if !ok {
		return nil
	}
	return b.ExportRTsForFamily(fam)
}

// EmptyForFamily reports whether no binding declares fam with at least one
// RT. Receive paths use it to keep default-allow until an operator opts in
// for that family: L3VPN until the first vpnv4 / vpnv6 binding, MUP until
// the first mup_ipv* binding. A family entry with no RTs is treated as
// undeclared so `vbctl vrf-bgp family add` with no --rt does not flip the
// global default-allow off and silently drop traffic on every other binding.
//
// EVPN does not use it. RT2s and RT3s need a binding whose VRF has a bridge
// facet and fail closed without one. RT5s and the host routes of RT2s go to
// the global VRF while no binding imports EVPN L3 routes, which
// ImportTargetsForEVPNL3 counts on its own (evpnL3DefaultAllowLocked): a
// binding of a bridge-only VRF does not end that default.
func (m *Manager) EmptyForFamily(fam bgp.Family) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.emptyForFamilyLocked(fam)
}

func (m *Manager) emptyForFamilyLocked(fam bgp.Family) bool {
	return m.index.declared[fam] == 0
}

// ImportFilterKey summarizes everything the import filter decides from for
// fam: whether EmptyForFamily still default-allows, and which VRF imports
// which RT. Two calls that return the same key place every received route
// in the same VRFs. A caller compares keys taken before and after a binding
// change to decide whether routes already received have to be evaluated
// again: an RT moving from one VRF to another, or a second VRF importing an
// RT another one already imports, changes where routes go even when the
// union of import RTs stays the same.
func (m *Manager) ImportFilterKey(fam bgp.Family) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.importFilterKeyLocked(fam)
}

// importFilterKeyLocked is ImportFilterKey under a held m.mu. It decides
// default-allow with emptyForFamilyLocked and collects RTs with imports, the
// same predicates EmptyForFamily and ImportTargetsForFamily apply.
// FamilyEVPN has its own key (evpnImportFilterKeyLocked).
func (m *Manager) importFilterKeyLocked(fam bgp.Family) string {
	if fam == bgp.FamilyEVPN {
		return m.evpnImportFilterKeyLocked()
	}
	if m.emptyForFamilyLocked(fam) {
		return ImportFilterDefaultAllow
	}
	return "import:" + m.importPairsLocked(fam)
}

// importPairsLocked lists, sorted and joined, each VRF and route target that
// imports under fam. The caller holds m.mu.
func (m *Manager) importPairsLocked(fam bgp.Family, more ...string) string {
	pairs := more
	for rt, names := range m.index.imports[fam] {
		for name := range names {
			pairs = append(pairs, name+"="+rt)
		}
	}
	slices.Sort(pairs)
	return strings.Join(slices.Compact(pairs), ",")
}

// ImportTarget is one VRF a received route is placed in.
type ImportTarget struct {
	Name string
	ID   uint32
}

// ImportTargetsForFamily returns every VRF whose binding imports one of rts
// under fam, by VRF name, and whether fam is still default-allow (no binding
// declares it with an RT, see EmptyForFamily). Both come from one snapshot
// of the bindings, so a concurrent Bind cannot make them disagree. A VRF
// appears once however many of its RTs match. Under default-allow targets is
// nil: the caller places the route in the global VRF.
//
// A binding's VRF always exists (Bind ensures it, and a VRF with a binding
// cannot be deleted), so a binding whose VRF has no id is skipped rather than
// placed in the global VRF.
func (m *Manager) ImportTargetsForFamily(rts []string, fam bgp.Family) (targets []ImportTarget, defaultAllow bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.emptyForFamilyLocked(fam) {
		return nil, true
	}
	var names []string
	m.importersLocked(rts, fam, func(name string) { names = append(names, name) })
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		// The id lookup takes vrf.Manager's read lock nested inside m.mu, as
		// MatchImportForFamily does.
		if id, ok := m.vrf.IDForName(name); ok {
			targets = append(targets, ImportTarget{Name: name, ID: id})
		}
	}
	return targets, false
}

// imports reports whether rt applies in the import direction.
func (rt RouteTarget) imports() bool { return rt.Direction.Has(DirectionImport) }

// MatchImport is the legacy L3VPN helper, retained as a thin wrapper over
// MatchImportForFamily. It checks VPNv4 then VPNv6 so a binding declared on
// only one of the two L3VPN families (e.g. via `vbctl vrf-bgp family add
// --family vpnv6`) still resolves, instead of silently failing because the
// legacy-expansion assumption (both families share the same RT set) no
// longer holds for unified-binding callers.
//
// Deprecated: use MatchImportForFamily; this wrapper exists for callers
// that have not migrated yet.
func (m *Manager) MatchImport(rts []string) (string, bool) {
	if vrf, _, ok := m.MatchImportForFamily(rts, bgp.FamilyVPNv4); ok {
		return vrf, true
	}
	vrf, _, ok := m.MatchImportForFamily(rts, bgp.FamilyVPNv6)
	return vrf, ok
}

// Empty reports whether no bindings are registered. L3VPN-receive callers
// historically used this for default-allow before any VrfBgpBind; new
// callers should use EmptyForFamily instead.
//
// Deprecated: use EmptyForFamily(FamilyVPNv4) for the same default-allow
// guard a L3VPN receive path needs.
func (m *Manager) Empty() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.bindings) == 0
}
