package cplane

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"google.golang.org/protobuf/proto"
)

type inputGrant struct {
	families        map[string]bool
	rts             map[string]bool
	prefixes, peers []netip.Prefix
	zonedPeers      []netip.Addr
}
type inputContext struct {
	spec      *v1.CplaneInputContext
	grants    []inputGrant
	families  []string
	endpoints []netip.Prefix
	teids     []teidScope
}
type teidScope struct {
	value uint32
	bits  uint8
}
type inputPolicy struct {
	spec           *v1.CplaneInputPolicy
	contexts       []inputContext
	maxPaths       int
	maxBatchEvents int
	// stale is T_stale, the one bound on forwarding on state the plugin has
	// not caught up with (stale_seconds).
	stale time.Duration
	// perGroup is true for keep and remove (and unspecified, which defaults
	// to keep); false for explicit strict.
	perGroup bool
	// removeOnLoss: a group an input loss affected is removed at once
	// (on_input_loss REMOVE) rather than kept for at most stale.
	removeOnLoss bool
}

// defaultStale is T_stale when stale_seconds is 0, and the least the SID
// hold check allows: the grace a condemned group waits for its delivery,
// which exists however the hold is set.
const defaultStale = 5 * time.Second

// maxStaleSeconds bounds stale_seconds.
const maxStaleSeconds = 30

// sidHoldPropagation is what the SID hold must cover besides T_stale: the
// time a withdrawal takes to reach this host.
const sidHoldPropagation = 25 * time.Second

// staleAllowed is the largest T_stale the SID hold covers. A stale entry
// steers traffic to a remote SID for up to T_stale after an update was
// lost; the hold keeps a removed SID's address from reuse for its length.
// Beyond defaultStale, which a condemned group already waits however the
// hold is set, T_stale must fit in the hold less the propagation.
func staleAllowed(hold time.Duration) time.Duration {
	return max(defaultStale, hold-sidHoldPropagation)
}

type inputDelivery struct {
	policy *inputPolicy
	held   map[sdk.BGPPathKey]bool
	// sources is told what is handed to the plugin; sweeper removes the
	// groups it condemns (sources.go, sweeper.go). Both are nil outside a
	// manager.
	sources *sourceTracker
	sweeper *sweeper
	// skipped is told of a route skipped as unnamed (unnamedRoute); nil
	// outside a manager.
	skipped func(*v1.PluginRoute)
}

// unnamedRoute reports whether r is a path the host could not encode and
// cannot name: it carries an encoding error and no identity. The plugin
// is never shown it, and could not name it in a group either, so such a
// route is counted and skipped rather than failing the input. A path the
// plugin was shown keeps its identity when it later fails to encode
// (routeContexts withdraws it then).
func unnamedRoute(r *v1.PluginRoute) bool {
	if r == nil || r.BgpPath == nil || r.BgpPath.EncodingError == "" {
		return false
	}
	_, ok := inputSDKRoute(r).BGPKey()
	return !ok
}

// tracker is the plugin's source tracker, nil for a plugin without an input
// policy.
func (d *inputDelivery) tracker() *sourceTracker {
	if d == nil {
		return nil
	}
	return d.sources
}

func inputPrefix(raw string, peer bool) (netip.Prefix, error) {
	if peer && !strings.Contains(raw, "/") {
		a, e := netip.ParseAddr(raw)
		if e != nil {
			return netip.Prefix{}, e
		}
		raw = netip.PrefixFrom(a, a.BitLen()).String()
	}
	p, e := netip.ParsePrefix(raw)
	if e != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid prefix %q", raw)
	}
	return p.Masked(), nil
}

// inputPrefixes parses a list of prefixes; with peer, an entry may also be a
// bare address.
func inputPrefixes(raws []string, peer bool) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range raws {
		p, err := inputPrefix(raw, peer)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// A prefix drops the interface zone and would grant the unzoned address.
// Keep zoned LS peers as exact addresses. Other registrations retain their
// existing peer matching rules.
func inputPeers(raws []string, ls bool) ([]netip.Prefix, []netip.Addr, error) {
	var prefixes []netip.Prefix
	var zoned []netip.Addr
	for _, raw := range raws {
		if ls && strings.Contains(raw, "%") {
			a, err := netip.ParseAddr(raw)
			if err != nil || a.Zone() == "" || a.Is4In6() {
				return nil, nil, fmt.Errorf("invalid zoned peer %q", raw)
			}
			zoned = append(zoned, a)
			continue
		}
		p, err := inputPrefix(raw, true)
		if err != nil {
			return nil, nil, err
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, zoned, nil
}

// inputRouteTargets parses route targets into the set of their wire encodings.
func inputRouteTargets(raws []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, raw := range raws {
		// Every form Parse accepts has an 8-byte encoding. The 20-byte IPv6
		// Address Specific one (RFC 5701) travels in another attribute, which
		// pathRouteTargets does not read: granted, it would match no route.
		rt, err := vpnid.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("route target %w", err)
		}
		data := rt.RouteTarget()
		out[string(data[:])] = true
	}
	return out, nil
}

func parseTEIDScope(raw string) (teidScope, error) {
	parts := strings.Split(raw, "/")
	if len(parts) != 2 {
		return teidScope{}, fmt.Errorf("TEID scope must be value/bits")
	}
	value, e := strconv.ParseUint(parts[0], 0, 32)
	if e != nil {
		return teidScope{}, e
	}
	bits, e := strconv.ParseUint(parts[1], 10, 8)
	if e != nil || bits > 32 {
		return teidScope{}, fmt.Errorf("invalid TEID prefix %q", raw)
	}
	mask := ^uint32(0) << (32 - bits)
	return teidScope{uint32(value) & mask, uint8(bits)}, nil
}
func rtFamily(f string) bool {
	if f == "vpnv4" || f == "vpnv6" || f == "evpn" || f == "mup_ipv4" || f == "mup_ipv6" {
		return true
	}
	spec, ok := bgp.LookupOpaqueFamily(bgp.Family(f))
	return ok && spec.HasRD
}
func familySubscribed(families []bgp.Family, parsed bgp.Family) bool {
	if len(families) == 0 {
		return true
	}
	for _, want := range families {
		if want == parsed {
			return true
		}
	}
	return false
}

// A source can replay more than requested, and during replacement an
// earlier subscription can resolve a new plugin by name. Require a policy
// for LS even in these cases. The policy checks the grant and peer.
func (p *plugin) acceptsRoute(ev bgp.RouteEvent) bool {
	return ev.Family != bgp.FamilyLS || p.input != nil
}

// A wildcard subscription includes LS only if a grant names it. Keep the
// stored subscription unchanged so it still follows the default families.
func (reg *Registration) subscribedFamilies() []bgp.Family {
	if len(reg.Families) == 0 && reg.hasLSInput() {
		return bgp.DeliverableFamilies()
	}
	return reg.Families
}

func (reg *Registration) hasLSInput() bool {
	for _, ctx := range reg.Input.GetContexts() {
		for _, grant := range ctx.GetGrants() {
			if slices.Contains(grant.GetFamilies(), string(bgp.FamilyLS)) {
				return true
			}
		}
	}
	return false
}

// checkDeliveredFamilies refuses a registration that names, in its
// subscription or in an input grant, a family no plugin receives: it would
// wait for routes that never come, and a replay of such a subscription fails.
// The demux checks the subscription again; nothing else checks the grants.
func checkDeliveredFamilies(reg *Registration) error {
	if slices.Contains(reg.Families, bgp.FamilyLS) && !reg.hasLSInput() {
		return fmt.Errorf("cplane: plugin %q: ls requires an input context granting ls", reg.Name)
	}
	for _, f := range reg.Families {
		if err := bgp.CheckDeliverableFamily(f); err != nil {
			return fmt.Errorf("cplane: plugin %q: %w", reg.Name, err)
		}
	}
	for _, c := range reg.Input.GetContexts() {
		for _, g := range c.GetGrants() {
			for _, f := range g.GetFamilies() {
				if err := bgp.CheckDeliverableFamily(bgp.Family(f)); err != nil {
					return fmt.Errorf("cplane: plugin %q: input %q: %w", reg.Name, c.GetName(), err)
				}
			}
		}
	}
	return nil
}

// uniqueFamilies drops repeated names, keeping the order. A snapshot lists
// the loc-rib once per name, so a repeated one would be replayed twice.
func uniqueFamilies(families []bgp.Family) []bgp.Family {
	var out []bgp.Family
	for _, f := range families {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func validateInputGrantFamily(ctxName, f string, g *v1.CplaneInputGrant, families []bgp.Family) error {
	parsed, e := bgp.ParseFamily(f)
	if e != nil {
		return fmt.Errorf("input %q: %w", ctxName, e)
	}
	if !familySubscribed(families, parsed) {
		return fmt.Errorf("input %q: family %s outside subscription", ctxName, f)
	}
	if rtFamily(f) {
		if len(g.RouteTargets) == 0 {
			return fmt.Errorf("input %q: RT-based family %s needs route targets", ctxName, f)
		}
		return nil
	}
	if parsed == bgp.FamilyLS {
		if len(g.RouteTargets) > 0 || len(g.Prefixes) > 0 || len(g.Peers) == 0 {
			return fmt.Errorf("input %q: ls needs explicit peers without RTs or prefixes", ctxName)
		}
		return nil
	}
	if _, isOpaque := bgp.LookupOpaqueFamily(parsed); isOpaque {
		if len(g.RouteTargets) > 0 || len(g.Prefixes) > 0 || len(g.Peers) == 0 {
			return fmt.Errorf("input %q: non-RD opaque family %s needs explicit peers without RTs or prefixes", ctxName, f)
		}
		return nil
	}
	if len(g.RouteTargets) > 0 || len(g.Prefixes) == 0 || len(g.Peers) == 0 {
		return fmt.Errorf("input %q: %s needs explicit prefixes and peers without RTs", ctxName, f)
	}
	return nil
}

func parseInputGrant(ctxName string, g *v1.CplaneInputGrant, families []bgp.Family, familySet map[string]bool) (inputGrant, error) {
	if g == nil || len(g.Families) == 0 || len(g.Families) > 8 || len(g.RouteTargets) > 128 || len(g.Peers) > 128 || len(g.Prefixes) > 128 {
		return inputGrant{}, fmt.Errorf("input %q: invalid grant bounds", ctxName)
	}
	grant := inputGrant{families: map[string]bool{}}
	for _, f := range g.Families {
		if e := validateInputGrantFamily(ctxName, f, g, families); e != nil {
			return inputGrant{}, e
		}
		grant.families[f] = true
		familySet[f] = true
	}
	var err error
	if grant.rts, err = inputRouteTargets(g.RouteTargets); err != nil {
		return inputGrant{}, fmt.Errorf("input %q: %w", ctxName, err)
	}
	if grant.prefixes, err = inputPrefixes(g.Prefixes, false); err != nil {
		return inputGrant{}, fmt.Errorf("input %q: %w", ctxName, err)
	}
	if grant.peers, grant.zonedPeers, err = inputPeers(g.Peers, grant.families[string(bgp.FamilyLS)]); err != nil {
		return inputGrant{}, fmt.Errorf("input %q: %w", ctxName, err)
	}
	return grant, nil
}

func parseInputContext(c *v1.CplaneInputContext, families []bgp.Family) (inputContext, error) {
	ctx := inputContext{spec: c}
	familySet := map[string]bool{}
	for _, g := range c.Grants {
		grant, err := parseInputGrant(c.Name, g, families, familySet)
		if err != nil {
			return inputContext{}, err
		}
		ctx.grants = append(ctx.grants, grant)
	}
	for f := range familySet {
		ctx.families = append(ctx.families, f)
	}
	sort.Strings(ctx.families)
	var err error
	if ctx.endpoints, err = inputPrefixes(c.EndpointPrefixes, false); err != nil {
		return inputContext{}, fmt.Errorf("input %q: %w", c.Name, err)
	}
	for _, raw := range c.TeidPrefixes {
		p, e := parseTEIDScope(raw)
		if e != nil {
			return inputContext{}, fmt.Errorf("input %q: %w", c.Name, e)
		}
		ctx.teids = append(ctx.teids, p)
	}
	for _, t := range c.DelegateMupTypes {
		if !delegableMUPType(t) {
			return inputContext{}, fmt.Errorf("input %q: only MUP ST1/ST2 may be delegated", c.Name)
		}
	}
	if len(c.DelegateMupTypes) > 0 && !familySet["mup_ipv4"] && !familySet["mup_ipv6"] {
		return inputContext{}, fmt.Errorf("input %q: MUP delegation without MUP input", c.Name)
	}
	if c.DelegateEvpn && (!delegableBridgeDomain(c.BridgeDomain) || !familySet["evpn"]) {
		return inputContext{}, fmt.Errorf("input %q: EVPN delegation needs a bridge domain and EVPN grant", c.Name)
	}
	return ctx, nil
}

func parseInputLossPolicy(spec *v1.CplaneInputPolicy) (stale time.Duration, perGroup, removeOnLoss bool, err error) {
	if _, ok := v1.CplaneInputLoss_name[int32(spec.OnInputLoss)]; !ok {
		return 0, false, false, fmt.Errorf("input: unknown on_input_loss %d", spec.OnInputLoss)
	}
	perGroup = spec.OnInputLoss != v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	if !perGroup && spec.StaleSeconds > 0 {
		return 0, false, false, fmt.Errorf("input: stale_seconds applies only to keep or remove on_input_loss")
	}
	if spec.StaleSeconds > maxStaleSeconds {
		return 0, false, false, fmt.Errorf("input: stale_seconds must be 0 (for %d) or 1..%d", int(defaultStale.Seconds()), maxStaleSeconds)
	}
	stale = defaultStale
	if spec.StaleSeconds > 0 {
		stale = time.Duration(spec.StaleSeconds) * time.Second
	}
	removeOnLoss = spec.OnInputLoss == v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE
	return stale, perGroup, removeOnLoss, nil
}

func parseInputPolicy(raw *v1.CplaneInputPolicy, families []bgp.Family) (*inputPolicy, error) {
	if raw == nil {
		return nil, nil
	}
	spec := proto.Clone(raw).(*v1.CplaneInputPolicy)
	if spec.Version != 1 || len(spec.Contexts) > 64 {
		return nil, fmt.Errorf("input: version 1 and at most 64 contexts required")
	}
	limit := int(spec.MaxPaths)
	if limit == 0 {
		limit = 4096
	}
	if limit > sdk.MaxInputPaths {
		return nil, fmt.Errorf("input: max_paths exceeds %d", sdk.MaxInputPaths)
	}
	if spec.MaxBatchEvents > 16 {
		return nil, fmt.Errorf("input: max_batch_events must be 0, 1, or 2..16")
	}
	batchLimit := max(1, int(spec.MaxBatchEvents))
	stale, perGroup, removeOnLoss, err := parseInputLossPolicy(spec)
	if err != nil {
		return nil, err
	}
	policy := &inputPolicy{
		spec: spec, maxPaths: limit, maxBatchEvents: batchLimit,
		stale: stale, perGroup: perGroup, removeOnLoss: removeOnLoss,
	}
	names := map[string]bool{}
	for _, c := range spec.Contexts {
		if c == nil || c.Name == "" || len(c.Name) > 63 || names[c.Name] || len(c.Grants) == 0 || len(c.Grants) > 64 {
			return nil, fmt.Errorf("input %q: invalid/duplicate context or grant count", c.GetName())
		}
		names[c.Name] = true
		ctx, err := parseInputContext(c, families)
		if err != nil {
			return nil, err
		}
		policy.contexts = append(policy.contexts, ctx)
	}
	return policy, nil
}

// configure wraps the operator's payload in the input envelope. callTimeoutMs
// is zero where no call timeout is to be sent (see envelopeCallTimeoutMs).
// With mupOutput, each context also states the scope normalizeMupUplink
// checks an uplink against, so a guest can leave out an uplink the host
// would refuse together with the rest of its composition.
func (p *inputPolicy) configure(payload []byte, callTimeoutMs uint32, mupOutput bool) ([]byte, error) {
	if p == nil {
		return payload, nil
	}
	cfg := &v1.PluginInputConfig{Version: 1, Payload: payload, Codec: bgp.BGPPathCodec, MaxPaths: uint32(p.maxPaths), CallTimeoutMs: callTimeoutMs}
	for _, c := range p.contexts {
		ctx := &v1.PluginInputContext{Name: c.spec.Name, Families: c.families}
		if mupOutput {
			ctx.MupOutput = c.mupOutputScope()
		}
		cfg.Contexts = append(cfg.Contexts, ctx)
	}
	return proto.Marshal(cfg)
}

// mupOutputScope is the context's uplink scope in the form the envelope
// carries it: masked endpoint prefixes and TEID prefixes as decimal
// "value/bits".
func (c *inputContext) mupOutputScope() *v1.PluginMupOutputScope {
	out := &v1.PluginMupOutputScope{DelegateMupTypes: slices.Clone(c.spec.DelegateMupTypes)}
	for _, e := range c.endpoints {
		out.EndpointPrefixes = append(out.EndpointPrefixes, e.String())
	}
	for _, t := range c.teids {
		out.TeidPrefixes = append(out.TeidPrefixes, fmt.Sprintf("%d/%d", t.value, t.bits))
	}
	return out
}
func inputSDKRoute(r *v1.PluginRoute) sdk.Route {
	out := sdk.Route{
		Family:         r.Family,
		Withdraw:       r.IsWithdraw,
		Peer:           r.Peer,
		PathID:         r.PathId,
		Contexts:       r.Contexts,
		OpaqueNLRI:     r.OpaqueNlri,
		OpaqueRouteKey: r.OpaqueRouteKey,
	}
	if p := r.BgpPath; p != nil {
		out.BGPPath = &sdk.BGPPath{Codec: p.Codec, AFI: uint16(p.Afi), SAFI: uint8(p.Safi), NLRI: p.Nlri, RouteKey: p.RouteKey, Attributes: p.Attributes, EncodingError: p.EncodingError}
	}
	return out
}
func nativePrefix(n gp.NLRI) (netip.Prefix, bool) {
	switch r := n.(type) {
	case *gp.IPAddrPrefix:
		return r.Prefix, r.Prefix.IsValid()
	case *gp.LabeledVPNIPAddrPrefix:
		return r.Prefix, r.Prefix.IsValid()
	case *gp.SRPolicyNLRI:
		endpoint, ok := netip.AddrFromSlice(r.Endpoint)
		if !ok || !endpoint.Is6() {
			return netip.Prefix{}, false
		}
		if endpoint.IsUnspecified() {
			// A color-only policy needs a grant covering all IPv6 endpoints.
			return netip.PrefixFrom(endpoint, 0), true
		}
		return netip.PrefixFrom(endpoint, 128), true
	case *gp.EVPNNLRI:
		if p, ok := r.RouteTypeData.(*gp.EVPNIPPrefixRoute); ok {
			return netip.PrefixFrom(p.IPPrefix, int(p.IPPrefixLength)).Masked(), true
		}
	case *gp.MUPNLRI:
		switch p := r.RouteTypeData.(type) {
		case *gp.MUPInterworkSegmentDiscoveryRoute:
			return p.Prefix, p.Prefix.IsValid()
		case *gp.MUPType1SessionTransformedRoute:
			return p.Prefix, p.Prefix.IsValid()
		case *gp.MUPDirectSegmentDiscoveryRoute:
			return netip.PrefixFrom(p.Address, p.Address.BitLen()), true
		case *gp.MUPType2SessionTransformedRoute:
			return netip.PrefixFrom(p.EndpointAddress, p.EndpointAddress.BitLen()), true
		}
	}
	return netip.Prefix{}, false
}
func pathRouteTargets(attrs []gp.PathAttributeInterface) map[string]bool {
	rts := map[string]bool{}
	for _, attr := range attrs {
		a, ok := attr.(*gp.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, ec := range a.Value {
			_, sub := ec.GetTypes()
			if sub == gp.EC_SUBTYPE_ROUTE_TARGET {
				if raw, e := ec.Serialize(); e == nil {
					rts[string(raw)] = true
				}
			}
		}
	}
	return rts
}

func (g *inputGrant) matches(family string, peer netip.Addr, rts map[string]bool, prefix netip.Prefix, hasPrefix bool) bool {
	if !g.families[family] {
		return false
	}
	if len(g.peers)+len(g.zonedPeers) > 0 && !endpointAllowed(peer, g.peers) && !slices.Contains(g.zonedPeers, peer) {
		return false
	}
	if len(g.rts) > 0 {
		rtOK := false
		for rt := range g.rts {
			if rts[rt] {
				rtOK = true
				break
			}
		}
		if !rtOK {
			return false
		}
	}
	if len(g.prefixes) == 0 {
		return true
	}
	if !hasPrefix {
		return false
	}
	for _, p := range g.prefixes {
		if prefixWithin(p, prefix) {
			return true
		}
	}
	return false
}

func (c *inputContext) matches(family string, peer netip.Addr, path *gobgppath.Path) bool {
	rts := pathRouteTargets(path.Attributes)
	n, hasPrefix := nativePrefix(path.NLRI)
	for i := range c.grants {
		if c.grants[i].matches(family, peer, rts, n, hasPrefix) {
			return true
		}
	}
	return false
}
func (p *inputPolicy) memberships(r *v1.PluginRoute) ([]string, error) {
	// LS grants match the peer alone. A TLV the packet library cannot
	// decode must not turn a valid LS update into a failed replay.
	path := &gobgppath.Path{}
	if r.Family == string(bgp.FamilyLS) {
		if b := r.BgpPath; b == nil || b.Afi != gp.AFI_LS || b.Safi != gp.SAFI_LS || b.EncodingError != "" {
			return nil, gobgppath.ErrMalformed
		}
	} else {
		decoded, err := gobgppath.Decode(inputSDKRoute(r))
		if err != nil {
			return nil, err
		}
		path = decoded
	}
	peer, e := netip.ParseAddr(r.Peer)
	if e != nil {
		return nil, e
	}
	var names []string
	for i := range p.contexts {
		c := &p.contexts[i]
		if c.matches(r.Family, peer, path) {
			names = append(names, c.spec.Name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// prepare executes on the delivery worker, after snapshot/live ordering.
func (d *inputDelivery) prepare(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
	if d == nil || d.policy == nil {
		return batch, nil
	}
	out := &v1.PluginEventBatch{}
	for _, ev := range batch.Events {
		prepared, err := d.prepareEvent(ev)
		if err != nil {
			return nil, err
		}
		if prepared != nil {
			out.Events = append(out.Events, prepared)
		}
	}
	return out, nil
}

// prepareEvent returns the event to deliver, or nil when the policy withholds
// it. A BGP replay start clears the paths the plugin was shown before it.
func (d *inputDelivery) prepareEvent(ev *v1.PluginEvent) (*v1.PluginEvent, error) {
	if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY && ev.ReplaySource == ReplaySourceBGP {
		d.held = map[sdk.BGPPathKey]bool{}
		d.sources.beginReplay(ev.Sequence)
	}
	if ev.Kind != v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE {
		return ev, nil
	}
	return d.prepareRoute(ev)
}

// prepareRoute applies the input policy to one route event.
func (d *inputDelivery) prepareRoute(ev *v1.PluginEvent) (*v1.PluginEvent, error) {
	r := ev.Route
	if r == nil {
		return nil, fmt.Errorf("input: missing route")
	}
	key, ok := inputSDKRoute(r).BGPKey()
	if !ok {
		if unnamedRoute(r) {
			if d.skipped != nil {
				d.skipped(r)
			}
			return nil, nil
		}
		return nil, fmt.Errorf("input: missing canonical path identity")
	}
	previous := d.held[key]
	contexts, err := d.routeContexts(r)
	if err != nil {
		return nil, err
	}
	var out *v1.PluginEvent
	switch {
	case len(contexts) > 0:
		if out, err = d.holdRoute(ev, key, contexts, previous); err != nil {
			return nil, err
		}
	case previous:
		out = d.releaseRoute(ev, key)
	}
	d.sources.hand(key, ev.Sequence, contexts, routeContextKey(r), routeDigest(r))
	return out, nil
}

// routeContexts returns the contexts that expose the route to the plugin. A
// withdraw belongs to no context. When the path carries BgpPath.EncodingError,
// a memberships error is not reported and the path matches no context; a path
// shown before is then withdrawn.
func (d *inputDelivery) routeContexts(r *v1.PluginRoute) ([]string, error) {
	if r.IsWithdraw {
		return nil, nil
	}
	contexts, err := d.policy.memberships(r)
	if err != nil && r.BgpPath.EncodingError == "" {
		return nil, err
	}
	return contexts, nil
}

// holdRoute records the path as shown to the plugin and emits a copy of its
// event carrying the contexts that matched.
func (d *inputDelivery) holdRoute(ev *v1.PluginEvent, key sdk.BGPPathKey, contexts []string, previous bool) (*v1.PluginEvent, error) {
	if !previous && len(d.held) >= d.policy.maxPaths {
		return nil, fmt.Errorf("input: max_paths exceeded")
	}
	if d.held == nil {
		d.held = map[sdk.BGPPathKey]bool{}
	}
	d.held[key] = true
	copied := proto.Clone(ev).(*v1.PluginEvent)
	copied.Route.Contexts = contexts
	copied.Route.SourceHandle = sourceHandle(key)
	return copied, nil
}

// releaseRoute forgets the path and emits a withdraw that carries only its
// identity, so the plugin cannot keep the payload it no longer receives.
// When the event is an update that took the path out of every context, its
// opaque NLRI is the new path's, which the plugin may not see, and is left
// out; a BGP withdraw's is kept: the one the peer sent in it, or the one
// GoBGP held when it withdraws the path itself (a session that ended).
func (d *inputDelivery) releaseRoute(ev *v1.PluginEvent, key sdk.BGPPathKey) *v1.PluginEvent {
	delete(d.held, key)
	r := ev.Route
	out := &v1.PluginRoute{
		Family: r.Family, Peer: r.Peer, PathId: r.PathId, IsWithdraw: true,
		OpaqueRouteKey: append([]byte(nil), r.OpaqueRouteKey...),
		BgpPath:        &v1.PluginBGPPath{Codec: r.BgpPath.Codec, Afi: r.BgpPath.Afi, Safi: r.BgpPath.Safi, RouteKey: append([]byte(nil), r.BgpPath.RouteKey...)},
		SourceHandle:   sourceHandle(key),
	}
	if r.IsWithdraw {
		out.OpaqueNlri = append([]byte(nil), r.OpaqueNlri...)
	}
	return &v1.PluginEvent{Kind: ev.Kind, Sequence: ev.Sequence, Route: out}
}

// sourceHandle is the handle a plugin uses to name a path as a group's
// source. It is derived from the path's identity alone, so it is the same
// in every event, replay and instance without a table to keep, and never
// zero, which names no source.
func sourceHandle(key sdk.BGPPathKey) uint64 {
	h := sha256.New()
	for _, field := range []string{key.Codec, key.Destination, key.Peer} {
		_ = binary.Write(h, binary.BigEndian, uint32(len(field)))
		_, _ = h.Write([]byte(field))
	}
	_ = binary.Write(h, binary.BigEndian, [3]uint32{uint32(key.AFI), uint32(key.SAFI), key.PathID})
	if v := binary.BigEndian.Uint64(h.Sum(nil)); v != 0 {
		return v
	}
	return 1
}

type delegationSource interface {
	SetDelegation(string, func(bgp.RouteEvent) bool)
}

// contextDelegates reports whether a context keeps routes away from the built-in
// appliers.
func contextDelegates(c *v1.CplaneInputContext) bool {
	return (c.GetDelegateEvpn() && delegableBridgeDomain(c.GetBridgeDomain())) ||
		slices.ContainsFunc(c.GetDelegateMupTypes(), delegableMUPType)
}

func (p *inputPolicy) hasDelegation() bool {
	if p != nil {
		for _, c := range p.contexts {
			if contextDelegates(c.spec) {
				return true
			}
		}
	}
	return false
}
func (p *inputPolicy) delegates(ev bgp.RouteEvent, target func(bgp.RouteEvent) (string, uint16, bool)) bool {
	if p == nil || ev.Family == bgp.FamilyLS {
		return false
	}
	r := EncodeRouteEvent(ev)
	if r.IsWithdraw {
		return false
	}
	path, err := gobgppath.Decode(inputSDKRoute(r))
	if err != nil {
		return false
	}
	for i := range p.contexts {
		c := &p.contexts[i]
		if !c.matches(r.Family, ev.Source.Peer, path) {
			continue
		}
		if c.delegatesEVPN(ev, target) || c.delegatesMUP(ev, target) {
			return true
		}
	}
	return false
}

// delegatesEVPN reports whether the context delegates this EVPN route. The
// target resolves the route's bridge domain, and is asked only when the event
// carries EVPN data and the context delegates EVPN.
func (c *inputContext) delegatesEVPN(ev bgp.RouteEvent, target func(bgp.RouteEvent) (string, uint16, bool)) bool {
	if ev.EVPN == nil || !c.spec.DelegateEvpn || !delegableBridgeDomain(c.spec.BridgeDomain) {
		return false
	}
	_, bd, ok := target(ev)
	return ok && uint32(bd) == c.spec.BridgeDomain
}

// delegatesMUP reports whether the context delegates this MUP route. The target
// resolves the route's VRF, and is asked only when the event carries MUP data.
func (c *inputContext) delegatesMUP(ev bgp.RouteEvent, target func(bgp.RouteEvent) (string, uint16, bool)) bool {
	if ev.MUP == nil {
		return false
	}
	name, _, ok := target(ev)
	if !ok || name != c.spec.MupVrf {
		return false
	}
	return c.delegatesMUPType(uint32(ev.MUP.Type))
}

// delegatesMUPType reports whether typ is one of the context's delegated MUP types.
func (c *inputContext) delegatesMUPType(typ uint32) bool {
	for _, t := range c.spec.DelegateMupTypes {
		if t == typ {
			return true
		}
	}
	return false
}
func contextsConflictDelegation(a, b *v1.CplaneInputContext) (evpnConflict, mupConflict bool) {
	evpnConflict = a.DelegateEvpn && b.DelegateEvpn && a.BridgeDomain == b.BridgeDomain
	mupConflict = len(a.DelegateMupTypes) > 0 && len(b.DelegateMupTypes) > 0 && a.MupVrf == b.MupVrf
	return evpnConflict, mupConflict
}

func (m *Manager) checkUnrestoredDelegationConflictsLocked(regName string, policy *inputPolicy) error {
	for name, u := range m.unrestored {
		if name == regName {
			continue
		}
		if u.input == nil {
			if len(policy.contexts) > 0 && m.services != nil {
				owners, err := m.services.inventoryOwners()
				if err != nil {
					return err
				}
				if owners[bpf.OwnerPluginBundle(name)] {
					return fmt.Errorf("cplane: %w: unrestored plugin %q holds forwarding state whose input policy is unknown; clean up first", ErrGrantHeld, name)
				}
			}
			continue
		}
		held := storedDelegation(u.input)
		for _, a := range policy.contexts {
			for _, b := range held.contexts {
				evpnC, mupC := contextsConflictDelegation(a.spec, b.spec)
				if evpnC || mupC {
					return fmt.Errorf("cplane: %w: the delegation of input %q is held by unrestored plugin %q", ErrGrantHeld, a.spec.Name, name)
				}
			}
		}
	}
	return nil
}

// checkContextDelegation refuses a delegation the registration's own
// capabilities, scope or context do not cover.
func checkContextDelegation(reg Registration, c inputContext) error {
	if len(c.spec.DelegateMupTypes) > 0 && !reg.Capabilities.Has(wasm.CapMUP) {
		return fmt.Errorf("MUP delegation requires mup capability")
	}
	if c.spec.DelegateEvpn && !reg.Capabilities.Has(wasm.CapEVPN) {
		return fmt.Errorf("EVPN delegation requires evpn capability")
	}
	if c.spec.MupVrf != "" && !reg.Scope.allowsVRF(c.spec.MupVrf) && len(c.spec.DelegateMupTypes) > 0 {
		return fmt.Errorf("MUP context VRF outside plugin scope")
	}
	for _, t := range c.spec.DelegateMupTypes {
		if t == 4 && (len(c.endpoints) == 0 || len(c.teids) == 0) {
			return fmt.Errorf("ST2 delegation needs explicit endpoint and TEID scopes")
		}
	}
	return nil
}

// checkDelegationFreeLocked refuses a delegation a running plugin holds.
func (m *Manager) checkDelegationFreeLocked(reg Registration, c inputContext) error {
	for name, other := range m.plugins {
		if name == reg.Name || other.input == nil {
			continue
		}
		for _, held := range other.input.policy.contexts {
			evpnC, mupC := contextsConflictDelegation(c.spec, held.spec)
			if evpnC {
				return fmt.Errorf("cplane: %w: bridge domain %d is delegated to plugin %q", ErrGrantHeld, c.spec.BridgeDomain, name)
			}
			if mupC {
				return fmt.Errorf("cplane: %w: the MUP routes of VRF %q are delegated to plugin %q", ErrGrantHeld, c.spec.MupVrf, name)
			}
		}
	}
	return nil
}

// sameInputPolicy ignores only differences in how the same route target
// is written. The held policy may come from a manifest that failed to load.
// Leave malformed targets intact and never edit either registration.
func sameInputPolicy(a, b *v1.CplaneInputPolicy) bool {
	if proto.Equal(a, b) {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	canonical := func(in *v1.CplaneInputPolicy) *v1.CplaneInputPolicy {
		out := proto.Clone(in).(*v1.CplaneInputPolicy)
		for _, c := range out.Contexts {
			for _, g := range c.GetGrants() {
				for i, raw := range g.GetRouteTargets() {
					if rt, err := vpnid.Parse(raw); err == nil {
						g.RouteTargets[i] = rt.String()
					}
				}
			}
		}
		return out
	}
	return proto.Equal(canonical(a), canonical(b))
}

// ErrInputPolicyHeld is a registration that changes the input policy of a
// plugin that is running or could not be restored. The request may be valid;
// it has to wait until the plugin is unregistered.
var ErrInputPolicyHeld = errors.New("input policy cannot be changed while it is held")

func (m *Manager) checkInputRegistration(reg Registration, policy *inputPolicy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.plugins[reg.Name]; old != nil && !sameInputPolicy(old.reg.Input, reg.Input) {
		return fmt.Errorf("cplane: plugin %q: %w: unregister the plugin and clean up before changing it", reg.Name, ErrInputPolicyHeld)
	}
	m.unrestoredMu.Lock()
	defer m.unrestoredMu.Unlock()
	if old, ok := m.unrestored[reg.Name]; ok && !sameInputPolicy(old.input, reg.Input) {
		return fmt.Errorf("cplane: plugin %q was not restored: %w: unregister the plugin to clean up before replacing it", reg.Name, ErrInputPolicyHeld)
	}
	if !policy.hasDelegation() {
		return nil
	}
	if m.resolveInputTarget == nil {
		return fmt.Errorf("delegation requires host input target resolver")
	}
	if _, ok := m.source.(delegationSource); !ok {
		return fmt.Errorf("source does not support explicit built-in delegation")
	}
	if err := m.checkUnrestoredDelegationConflictsLocked(reg.Name, policy); err != nil {
		return err
	}
	for _, c := range policy.contexts {
		if err := m.checkDelegationFreeLocked(reg, c); err != nil {
			return err
		}
	}
	return nil
}

// reserveInputDelegation keeps the routes a stored plugin was delegated away
// from the built-in appliers until it is registered or unregistered. The
// plugin's forwarding state may still be installed, so this must hold most of
// all for a plugin that will not start, also because its policy no longer
// parses. It reports whether the policy delegates anything.
func (m *Manager) reserveInputDelegation(reg Registration) bool {
	policy := storedDelegation(reg.Input)
	ds, ok := m.source.(delegationSource)
	if !ok || !policy.hasDelegation() {
		return false
	}
	ds.SetDelegation(reg.Name, m.delegationMatcher(policy))
	if r, ok := m.source.(BuiltinRetractor); ok {
		r.RetractClaimedFromBuiltins()
	}
	return true
}

// storedDelegation reads from a stored policy only what decides which routes
// it delegates. For a policy parseInputPolicy accepts, it delegates the same
// routes. Nothing in it is refused: what has no bearing on a delegation is
// ignored, such as a family that has since left the configuration, and a
// restriction that is missing or cannot be read does not restrict. The context
// still bounds the delegation to its bridge domain, or to its VRF and the MUP
// route types that can be delegated.
func storedDelegation(raw *v1.CplaneInputPolicy) *inputPolicy {
	policy := &inputPolicy{spec: raw}
	for _, c := range raw.GetContexts() {
		if c == nil {
			continue
		}
		c = proto.Clone(c).(*v1.CplaneInputContext)
		c.DelegateMupTypes = slices.DeleteFunc(c.DelegateMupTypes, func(t uint32) bool { return !delegableMUPType(t) })
		if !delegableBridgeDomain(c.BridgeDomain) {
			c.DelegateEvpn = false
		}
		ctx := inputContext{spec: c}
		for _, g := range c.Grants {
			ctx.grants = append(ctx.grants, storedGrant(g))
		}
		if len(c.DelegateMupTypes) > 0 {
			ctx.grantUnnamed("mup_ipv4", "mup_ipv6")
		}
		if c.DelegateEvpn {
			ctx.grantUnnamed("evpn")
		}
		policy.contexts = append(policy.contexts, ctx)
	}
	return policy
}

// storedGrant reads a grant of a stored policy. A list with a malformed entry
// is left nil, which matches every route, and a grant that names no family may
// have been of any family that can be delegated.
func storedGrant(g *v1.CplaneInputGrant) inputGrant {
	grant := inputGrant{families: map[string]bool{}}
	for _, f := range g.GetFamilies() {
		if f != "" {
			grant.families[f] = true
		}
	}
	if len(grant.families) == 0 {
		grant.families = map[string]bool{"mup_ipv4": true, "mup_ipv6": true, "evpn": true}
	}
	grant.rts, _ = inputRouteTargets(g.GetRouteTargets())
	grant.prefixes, _ = inputPrefixes(g.GetPrefixes(), false)
	grant.peers, grant.zonedPeers, _ = inputPeers(g.GetPeers(), grant.families[string(bgp.FamilyLS)])
	return grant
}

// grantUnnamed grants every route of the families when no grant of the context
// names any of them. A delegation is accepted only with such a grant, so what
// it was restricted to is missing from the stored policy.
func (c *inputContext) grantUnnamed(families ...string) {
	for _, g := range c.grants {
		for _, f := range families {
			if g.families[f] {
				return
			}
		}
	}
	grant := inputGrant{families: map[string]bool{}}
	for _, f := range families {
		grant.families[f] = true
	}
	c.grants = append(c.grants, grant)
}

// delegableMUPType reports whether t is a session type, the only MUP routes a
// policy may delegate.
func delegableMUPType(t uint32) bool {
	return t == uint32(bgp.MUPRouteTypeT1ST) || t == uint32(bgp.MUPRouteTypeT2ST)
}

// delegableBridgeDomain reports whether bd names a bridge domain an EVPN
// context may delegate. Zero means no bridge domain (for example EVPN RT5).
func delegableBridgeDomain(bd uint32) bool {
	return bd > 0 && bd <= 65535
}

func (m *Manager) delegationMatcher(p *inputPolicy) func(bgp.RouteEvent) bool {
	return func(ev bgp.RouteEvent) bool {
		if m.resolveInputTarget == nil {
			return false
		}
		return p.delegates(ev, m.resolveInputTarget)
	}
}
