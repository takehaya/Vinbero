// Package customcontroller implements the shared custom SRv6 behavior example.
package customcontroller

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

const localSIDName = "self"

// Controller owns the route view and pending declarations for one serial instance.
type Controller struct {
	client       *cplane.Client
	config       Config
	routes       cplane.RouteView
	log          func(cplane.LogLevel, string)
	allocatedSID string

	localSIDPending, advertisePending                             bool
	headendUnavailable, localSIDUnavailable, advertiseUnavailable bool

	// Under an input policy headends are declared as a composition; inputWait
	// holds them back after a refused declaration until the next replay ends.
	composition, inputWait bool
	revision               uint64

	// restating is set while the call that ends a replay runs: its groups
	// declaration restates every prefix. See declareGroups.
	restating bool

	// skipped counts the routes of one Update batch left out for a segment
	// that cannot be declared; the first few are logged one by one.
	skipped int
}

// maxGroupsPerDeclaration is how many groups one commit carries.
const maxGroupsPerDeclaration = 1024

// New decodes the JSON configuration, completes it from the registration's
// grants and starts the controller. Native and WASM adapters both call it.
func New(data []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	config, err := DecodeConfig(data, grants)
	if err != nil {
		return nil, err
	}
	return NewWithConfig(config, client, log)
}

// NewFromConfigure starts the controller from the bytes the host passes to
// configure: the JSON configuration without an input policy, and with one the
// input envelope, whose payload is that configuration. Bytes that are not an
// envelope decode, and fail, exactly as in New; features is read only for an
// envelope. Under a policy the controller declares its headends as a
// composition and does not advertise: such a configuration is refused.
func NewFromConfigure(data []byte, features func() uint64, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if !inputEnvelope(data) {
		return New(data, grants, client, log)
	}
	input, err := cplane.DecodeInputConfig(data, features())
	if err != nil {
		return nil, err
	}
	config, err := DecodeConfig(input.Payload, grants)
	if err != nil {
		return nil, err
	}
	if config.advertises() {
		return nil, fmt.Errorf("advertising under an input policy is not supported by this controller yet; register without an input policy to advertise")
	}
	if config.HeadendSource == "" {
		return nil, fmt.Errorf("routing.headend_source is required under an input policy: the host lends its encap source only outside a policy")
	}
	return newController(config, client, log, true, !slices.Contains(grants.Capabilities, "headend"))
}

// inputEnvelope tells the input envelope from a JSON configuration. The host
// encodes the envelope as a protobuf message whose first field is its version,
// a varint (tag byte 0x08), which no JSON text starts with.
func inputEnvelope(data []byte) bool { return len(data) > 0 && data[0] == 0x08 }

// NewWithConfig owns a copy of the configuration, including endpoint bytes.
// It takes the configuration as given: a SID is allocated when Locator and Slot
// are set and advertised when Prefix, VRF and NextHop are set too. Adapters
// validate their own configuration, usually through Routing.Resolve, first.
// A metadata error disables advertisements if the headend can still run.
func NewWithConfig(config Config, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	return newController(config, client, log, false, false)
}

// newController checks and runs a configuration. composition selects the
// output of an input policy; noHeadend means no headend grant under one.
func newController(config Config, client *cplane.Client, log func(cplane.LogLevel, string), composition, noHeadend bool) (*Controller, error) {
	if config.Behavior == 0 {
		config.Behavior = DefaultBehavior
	}
	if config.Behavior > 0xffff {
		return nil, fmt.Errorf("behavior must fit in 16 bits")
	}
	if config.ArgumentLen > 128 {
		return nil, fmt.Errorf("argument_len must be <= 128")
	}
	if config.HeadendArgumentLen > 64 {
		return nil, fmt.Errorf("headend_argument_len must be <= 64")
	}
	if config.HeadendArgumentLen > 0 && config.HeadendArgumentLen < 64 && (config.HeadendArgument>>config.HeadendArgumentLen) != 0 {
		return nil, fmt.Errorf("headend_argument 0x%x overflows %d bits", config.HeadendArgument, config.HeadendArgumentLen)
	}
	config.HeadendPrefixes = append([]netip.Prefix(nil), config.HeadendPrefixes...)
	for i, prefix := range config.HeadendPrefixes {
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid IPv4 headend prefix %q", prefix)
		}
		config.HeadendPrefixes[i] = prefix.Masked()
	}
	config.AuxRaw = append([]byte(nil), config.AuxRaw...)
	if config.advertises() {
		if err := cplane.CheckAdvertisedMetadata(config.PrefixSIDSubSubTLVs, config.LargeCommunities); err != nil {
			if config.ReceiveNone || noHeadend {
				return nil, fmt.Errorf("the host would refuse every advertisement: %w", err)
			}
			config.advertiseWarning = "advertisements disabled: " + err.Error()
		}
	}
	if client == nil {
		return nil, fmt.Errorf("custom behavior requires a declaration client")
	}
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	if config.advertiseWarning != "" {
		log(cplane.LogWarn, config.advertiseWarning)
	}
	for _, w := range config.vrfWarnings {
		log(cplane.LogWarn, w)
	}
	if config.ReceiveNone {
		log(cplane.LogInfo, "headend scope has no IPv4 prefix; accepting no IPv4 routes")
	}
	c := &Controller{client: client, config: config, log: log, composition: composition, headendUnavailable: noHeadend,
		localSIDPending: true, advertisePending: !composition && !config.advertises()}
	if noHeadend {
		log(cplane.LogInfo, "headend unavailable; running without headend writes")
	}
	if config.HeadendGroups && !composition {
		return nil, fmt.Errorf("routing.headend_groups needs an input policy")
	}
	c.routes.Accept = c.acceptsRoute
	c.routes.Trim = trimRoute
	c.routes.TrackPrefixes = config.HeadendGroups
	c.reconcile()
	return c, nil
}

// Tick retries declarations, including a local SID whose notification was lost.
func (c *Controller) Tick(int64) {
	c.reconcile()
}

// maxSteeringLogsPerBatch caps per-route info logs within one Update call so
// bulk bursts and RIB replays do not spend hostcall budget emitting lines the
// host rate-limiter discards, while small live updates still log every prefix.
const maxSteeringLogsPerBatch = 4

// Observe logs waiting routes. The host retries them.
func (c *Controller) Observe(events []cplane.Event) {
	for _, ev := range events {
		o := ev.Observation
		if ev.Kind == cplane.EventObservation && o.PublicationState == "current" && o.Key == "paths" && !o.Removed {
			c.log(cplane.LogInfo, fmt.Sprintf("%s paths=%q", o.Topic, o.Value))
		}
		if ev.Kind != cplane.EventObservation || o.Topic != observe.Self || o.Removed {
			continue
		}
		if s, err := observe.Decode(o.Value); err == nil && s.State == observe.Waiting {
			c.log(cplane.LogInfo, "waiting for "+o.Key+": "+s.Text)
		}
	}
}

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	c.skipped = 0
	c.routes.Update(events)
	if c.skipped > maxSteeringLogsPerBatch {
		c.log(cplane.LogWarn, fmt.Sprintf("skipped %d more routes whose segment cannot be declared", c.skipped-maxSteeringLogsPerBatch))
	}
	logged := 0
	for _, ev := range events {
		if logged < maxSteeringLogsPerBatch && ev.Kind == cplane.EventRoute && !ev.Route.Withdraw && c.steers(ev.Route) {
			c.log(cplane.LogInfo, "steering "+ev.Route.Prefix)
			logged++
		}
		if ev.Kind == cplane.EventEndOfReplay && ev.ReplaySource == cplane.BGPSource {
			c.endOfReplay()
		}
		if c.config.allocates() && !c.localSIDUnavailable && ev.Kind == cplane.EventLocalSID && ev.LocalSID.Name == localSIDName && ev.LocalSID.SID != "" {
			c.allocatedSID = ev.LocalSID.SID
			c.localSIDPending = false
			// A SID event cannot discharge a pending withdrawal.
			if c.config.advertises() {
				c.advertisePending = !c.advertiseUnavailable
			}
		}
	}
	c.reconcile()
	c.restating = false
	return nil
}

// endOfReplay ends a wait for the input. Under a policy an incomplete input
// releases the plugin's local SIDs unseen and refuses to open declarations,
// so each replay declares them again, also after a refusal.
func (c *Controller) endOfReplay() {
	c.inputWait = false
	c.restating = true
	if !c.composition || !c.config.allocates() || c.localSIDPending {
		return
	}
	err := c.client.ApplyLocalSIDs(c.localSIDs())
	c.localSIDUnavailable = errors.Is(err, cplane.ErrBeginRefused)
	if err != nil && !c.localSIDUnavailable {
		c.log(cplane.LogWarn, err.Error())
	}
}

func (c *Controller) localSIDs() []cplane.LocalSID {
	if !c.config.allocates() {
		return nil
	}
	return []cplane.LocalSID{{
		Name: localSIDName, Locator: c.config.Locator, Slot: c.config.Slot,
		DecapVRF: c.config.DecapVRF, AuxRaw: c.config.AuxRaw, ArgumentLen: c.config.ArgumentLen,
		CSIDFlavor: c.config.CSIDFlavor, ExpectedCSIDFormat: c.config.ExpectedCSIDFormat,
	}}
}

// acceptsRoute is the route view's filter. A path is kept only when its
// segment can be declared, so the path chosen for a prefix is always one
// that can be: a preferred path with a SID the host refuses, or one the
// configured argument cannot be written into, does not hide a usable one.
// A path that stops being usable leaves the view, as on a withdrawal.
func (c *Controller) acceptsRoute(r cplane.Route) bool {
	if !c.matchesRoute(r) {
		return false
	}
	if _, err := c.segment(r); err != nil {
		c.skipped++
		if c.skipped <= maxSteeringLogsPerBatch {
			c.log(cplane.LogWarn, fmt.Sprintf("skipping a path for %s: %v", r.Prefix, err))
		}
		return false
	}
	return true
}

// steers tells whether the view keeps r, without logging.
func (c *Controller) steers(r cplane.Route) bool {
	if !c.matchesRoute(r) {
		return false
	}
	_, err := c.segment(r)
	return err == nil
}

func (c *Controller) matchesRoute(r cplane.Route) bool {
	if r.Family != "vpnv4" || r.EndpointBehavior != c.config.Behavior || r.SRv6SID == "" {
		return false
	}
	if c.composition && len(r.Contexts) == 0 {
		return false
	}
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil || !prefix.Addr().Is4() {
		return false
	}
	if c.config.ReceiveNone {
		return false
	}
	if len(c.config.HeadendPrefixes) > 0 && !within(c.config.HeadendPrefixes, prefix) {
		return false
	}
	return c.matchesMetadata(r)
}

func (c *Controller) matchesMetadata(r cplane.Route) bool {
	if c.config.MatchSubSubTLVType != nil {
		found := false
		for _, sub := range r.PrefixSIDSubSubTLVs {
			if sub.Type == *c.config.MatchSubSubTLVType {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if c.config.MatchLargeCommunity != nil {
		found := false
		for _, lc := range r.LargeCommunities {
			if lc == *c.config.MatchLargeCommunity {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Pending declarations survive a refusal and are retried on ticks, including
// when no new BGP update arrives; declareHeadends says how a policy differs.
// A BGP replay suspends headend declarations across event batches and ticks
// until its end marker.
func (c *Controller) reconcile() {
	if c.config.publish && !c.routes.Replaying() && !c.inputWait {
		paths := cplane.Publication{Key: []byte("paths"), Value: []byte(fmt.Sprint(c.routes.Len()))}
		if err := c.client.Publish([]cplane.Publication{paths}); err != nil {
			c.log(cplane.LogWarn, err.Error())
		}
	}
	if c.advertisePending && !c.config.advertises() {
		c.advertisePending = !c.optionalCleanup(c.client.ApplyAdvertise(nil))
	}
	if c.localSIDPending && (c.config.allocates() || !c.advertisePending) {
		desired := c.localSIDs()
		err := c.client.ApplyLocalSIDs(desired)
		if len(desired) == 0 {
			c.localSIDPending = !c.optionalCleanup(err)
		} else if errors.Is(err, cplane.ErrBeginRefused) {
			c.localSIDPending, c.localSIDUnavailable = false, true
			c.log(cplane.LogInfo, "local SID unavailable; running without local SID writes")
		} else if err != nil {
			c.log(cplane.LogWarn, err.Error())
		}
		// A successful declaration can lose its allocation notification when
		// the host queue is full. Retry until the matching SID event arrives.
	}
	if c.advertisePending && c.config.advertises() && c.allocatedSID != "" {
		err := c.client.ApplyAdvertise([]cplane.AdvertisedRoute{{
			Family: "vpnv4", VRF: c.config.VRF, Prefix: c.config.Prefix,
			SRv6SID: c.allocatedSID, EndpointBehavior: c.config.Behavior, NextHop: c.config.NextHop,
			PrefixSIDSubSubTLVs: c.config.PrefixSIDSubSubTLVs,
			LargeCommunities:    c.config.LargeCommunities,
		}})
		// Accepted with the route waiting (its VRF unbound, say), it stands:
		// the host advertises it once it can go out.
		if cplane.Accepted(err) {
			c.advertisePending = false
		} else if errors.Is(err, cplane.ErrBeginRefused) {
			c.advertisePending, c.advertiseUnavailable = false, true
			c.log(cplane.LogInfo, "advertise unavailable; running without advertisements")
		} else {
			c.log(cplane.LogWarn, err.Error())
		}
	}
	// With groups the end of a replay declares even when no prefix is
	// left: that declaration states the replay's declaration complete.
	if (c.routes.Pending() || c.restating) && !c.headendUnavailable && !c.inputWait {
		c.declareHeadends()
	}
}

// declareHeadends declares the whole headend set, or with HeadendGroups the
// groups of the prefixes that changed. Without a policy a refused
// begin means no headend writes and other failures retry on events and ticks.
// Under a policy the host refuses a begin only while the input is incomplete,
// which a replay clears; other failures are reported and declared again on the
// next route change, and the host retries a composition it could not apply.
func (c *Controller) declareHeadends() {
	var err error
	if c.config.HeadendGroups {
		c.declareGroups()
		return
	} else if c.composition {
		c.revision++
		err = c.client.ApplyComposition(cplane.Composition{Revision: c.revision, Headends: c.forwarding()})
	} else {
		err = c.client.ApplyHeadendV4(c.headendEntries())
	}
	switch {
	case err == nil:
		c.routes.Applied()
		c.log(cplane.LogInfo, "declared headend")
	case errors.Is(err, cplane.ErrBeginRefused) && c.composition:
		c.inputWait = true
		c.log(cplane.LogInfo, "input not ready; declaring headends again after the next replay")
	case errors.Is(err, cplane.ErrBeginRefused):
		c.headendUnavailable = true
		c.log(cplane.LogInfo, "headend unavailable; running without headend writes")
	default:
		if c.composition {
			c.routes.Applied()
		}
		c.log(cplane.LogWarn, err.Error())
	}
}

// declareGroups declares one group per changed prefix, in commits of at
// most maxGroupsPerDeclaration groups, and keeps no record of what the
// host took. A route change declares the prefixes that call touched, an
// empty group for a prefix left without a usable path, which removes its
// entry. During a replay nothing is declared; the call that ends it
// declares every prefix that has an entry and, with its last commit, states
// the declaration complete, so the host removes the groups it did not name.
//
// The plugin never declares again what the host did not take. The host
// keeps and retries a group of a commit it accepted but cannot apply yet.
// When it takes nothing of a commit (its limits, a failure), it replays the
// input after a delay, and the declaration at the end of that replay is the
// repair; until then it removes nothing for not having been declared. So a
// commit that fails is logged and ends this call's declaration. A refused
// begin waits for the end of the next replay, as the composition does. A
// group the client refuses as malformed is reported and left out, the rest
// are declared, and the declaration is not stated complete: the host keeps
// the group that prefix had.
func (c *Controller) declareGroups() {
	prefixes := c.routes.ChangedPrefixes()
	c.routes.Applied()
	groups := make([]cplane.GroupReplace, 0, len(prefixes))
	for _, prefix := range prefixes {
		g := c.group(prefix)
		if c.restating && len(g.Headends) == 0 {
			continue
		}
		groups = append(groups, g)
	}
	whole := true
	for {
		batch := groups[:min(len(groups), maxGroupsPerDeclaration)]
		groups = groups[len(batch):]
		last := len(groups) == 0
		taken, dropped := c.declareBatch(batch, c.restating && whole && last)
		if !taken {
			return
		}
		whole = whole && !dropped
		if last {
			break
		}
	}
	c.log(cplane.LogInfo, "declared headend")
}

// declareBatch declares one commit's groups, stating the declaration
// complete if complete is set, and reports whether the host took it and
// whether a malformed group was left out, which withdraws the statement.
func (c *Controller) declareBatch(batch []cplane.GroupReplace, complete bool) (taken, dropped bool) {
	for {
		if len(batch) == 0 && !complete {
			return true, dropped
		}
		apply := c.client.ApplyGroups
		if complete {
			apply = c.client.CompleteGroups
		}
		err := apply(batch)
		var malformed *cplane.GroupError
		switch {
		case err == nil:
			return true, dropped
		case errors.Is(err, cplane.ErrBeginRefused):
			c.inputWait = true
			c.log(cplane.LogInfo, "input not ready; declaring headends again after the next replay")
			return false, dropped
		case errors.As(err, &malformed):
			c.log(cplane.LogError, err.Error())
			rest := slices.DeleteFunc(slices.Clone(batch), func(g cplane.GroupReplace) bool { return g.Key == malformed.Key })
			if len(rest) == len(batch) {
				return false, true
			}
			batch, dropped, complete = rest, true, false
		default:
			c.log(cplane.LogWarn, fmt.Sprintf("%v; the host replays the input and the groups are declared again then", err))
			return false, dropped
		}
	}
}

// group is one prefix's group: the entry for the path forwarding() would
// choose for it, built from that path only.
func (c *Controller) group(prefix string) cplane.GroupReplace {
	g := cplane.GroupReplace{Key: prefix}
	var bestKey cplane.PathKey
	var best cplane.Route
	haveBest := false
	c.routes.RangePrefix(prefix, func(key cplane.PathKey, route cplane.Route) {
		if !haveBest || lessPath(key, bestKey) {
			bestKey, best, haveBest = key, route, true
		}
	})
	if !haveBest {
		return g
	}
	seg, err := c.segment(best)
	if err != nil {
		return g
	}
	if len(best.Contexts) > 0 {
		g.Context = best.Contexts[0]
	}
	g.Sources = []uint64{best.SourceHandle}
	g.Headends = []cplane.HeadendEntry{{TriggerPrefix: prefix, Segments: []string{seg}, SrcAddr: c.config.HeadendSource, VRF: c.config.HeadendVRF}}
	return g
}

func trimRoute(r cplane.Route) cplane.Route {
	var ctx []string
	if len(r.Contexts) > 0 {
		ctx = []string{r.Contexts[0]}
	}
	return cplane.Route{
		Prefix:       r.Prefix,
		SRv6SID:      r.SRv6SID,
		SIDStructure: r.SIDStructure,
		Contexts:     ctx,
		SourceHandle: r.SourceHandle,
	}
}

func (c *Controller) headendEntries() []cplane.HeadendEntry {
	set := c.forwarding()
	entries := make([]cplane.HeadendEntry, len(set))
	for i, h := range set {
		entries[i] = h.Entry
	}
	return entries
}

// One forwarding entry per prefix. Keep every input path whose segment can
// be declared (acceptsRoute), then choose one deterministically by RD, peer
// and ADD-PATH ID. This example does not implement
// BGP best-path selection; another plugin can choose its own policy here.
// Under a policy the entry is declared in the first input context of the
// chosen path, in the host's order; without one routes carry no context.
func (c *Controller) forwarding() []cplane.ForwardingHeadend {
	type candidate struct {
		key   cplane.PathKey
		route cplane.Route
	}
	chosen := map[string]candidate{}
	c.routes.Range(func(key cplane.PathKey, route cplane.Route) {
		old, found := chosen[key.Prefix]
		if !found || lessPath(key, old.key) {
			chosen[key.Prefix] = candidate{key, route}
		}
	})
	prefixes := make([]string, 0, len(chosen))
	for prefix := range chosen {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	set := make([]cplane.ForwardingHeadend, 0, len(prefixes))
	for _, prefix := range prefixes {
		route := chosen[prefix].route
		seg, err := c.segment(route)
		if err != nil {
			continue
		}
		h := cplane.ForwardingHeadend{Entry: cplane.HeadendEntry{TriggerPrefix: prefix, Segments: []string{seg}, SrcAddr: c.config.HeadendSource, VRF: c.config.HeadendVRF}}
		if len(route.Contexts) > 0 {
			h.Context = route.Contexts[0]
		}
		set = append(set, h)
	}
	return set
}

// segment is the segment of route's headend entry, or why it has none: a
// SID that does not parse, an argument that cannot be written into it, or a
// result that is not an SRv6 node address. The host refuses a whole
// declaration with one such entry, so acceptsRoute keeps such paths out of
// the view. It depends only on the route and the configuration, so a path
// the view holds always has one.
func (c *Controller) segment(route cplane.Route) (string, error) {
	seg, err := netip.ParseAddr(route.SRv6SID)
	if err != nil {
		return "", fmt.Errorf("invalid SRv6 SID %q: %w", route.SRv6SID, err)
	}
	if c.config.HeadendArgumentLen > 0 {
		seg, err = cplane.WithSIDArgument(seg, route.SIDStructure, uint8(c.config.HeadendArgumentLen), c.config.HeadendArgument)
		if err != nil {
			return "", err
		}
	}
	if !seg.Is6() || seg.Is4In6() || seg.Zone() != "" || !seg.IsGlobalUnicast() {
		return "", fmt.Errorf("segment %s is not an SRv6 node address", seg)
	}
	return seg.String(), nil
}

// The example has no overlapping open transactions. In ABI 1 an optional kind
// that cannot begin is unavailable (e.g. a headend-only receiver has no sender
// capabilities). Once cleanup can begin, every failed commit stays retryable.
func (c *Controller) optionalCleanup(err error) bool {
	// Accepted with a withdrawal the host retries on its own, the empty
	// set stands as well.
	if cplane.Accepted(err) || errors.Is(err, cplane.ErrBeginRefused) {
		return true
	}
	c.log(cplane.LogWarn, err.Error())
	return false
}

func lessPath(a, b cplane.PathKey) bool {
	if a.RD != b.RD {
		return a.RD < b.RD
	}
	if a.Peer != b.Peer {
		return a.Peer < b.Peer
	}
	return a.PathID < b.PathID
}
