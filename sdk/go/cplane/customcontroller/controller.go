// Package customcontroller implements the shared custom SRv6 behavior example.
package customcontroller

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"github.com/takehaya/vinbero/sdk/go/cplane"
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
}

// New decodes the JSON configuration, completes it from the registration's
// grants and starts the controller. Native and WASM adapters both call it.
func New(data []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	config, err := DecodeConfig(data, grants)
	if err != nil {
		return nil, err
	}
	return NewWithConfig(config, client, log)
}

// NewWithConfig owns a copy of the configuration, including endpoint bytes.
// It takes the configuration as given: a SID is allocated when Locator and Slot
// are set and advertised when Prefix, VRF and NextHop are set too. Adapters
// validate their own configuration, usually through Routing.Resolve, first.
func NewWithConfig(config Config, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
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
	if client == nil {
		return nil, fmt.Errorf("custom behavior requires a declaration client")
	}
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	if config.ReceiveNone {
		log(cplane.LogInfo, "headend scope has no IPv4 prefix; accepting no IPv4 routes")
	}
	c := &Controller{client: client, config: config, log: log,
		localSIDPending: true, advertisePending: !config.advertises()}
	c.routes.Accept = c.acceptsRoute
	c.reconcile()
	return c, nil
}

// Tick retries declarations, including a local SID whose notification was lost.
func (c *Controller) Tick(int64) { c.reconcile() }

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	c.routes.Update(events)
	for _, ev := range events {
		if ev.Kind == cplane.EventRoute && !ev.Route.Withdraw && c.acceptsRoute(ev.Route) {
			c.log(cplane.LogInfo, "steering "+ev.Route.Prefix)
		}
		if c.config.allocates() && !c.localSIDUnavailable && ev.Kind == cplane.EventLocalSID && ev.LocalSID.Name == localSIDName && ev.LocalSID.SID != "" {
			c.allocatedSID = ev.LocalSID.SID
			c.localSIDPending = false
			c.advertisePending = c.config.advertises() && !c.advertiseUnavailable
		}
	}
	c.reconcile()
	return nil
}

func (c *Controller) acceptsRoute(r cplane.Route) bool {
	if r.Family != "vpnv4" || r.EndpointBehavior != c.config.Behavior || r.SRv6SID == "" {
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
// when no new BGP update arrives. A BGP replay suspends headend declarations
// across event batches and ticks until its end marker.
func (c *Controller) reconcile() {
	if c.advertisePending && !c.config.advertises() {
		c.advertisePending = !c.optionalCleanup(c.client.ApplyAdvertise(nil))
	}
	if c.localSIDPending && (c.config.allocates() || !c.advertisePending) {
		var desired []cplane.LocalSID
		if c.config.allocates() {
			desired = []cplane.LocalSID{{
				Name: localSIDName, Locator: c.config.Locator, Slot: c.config.Slot,
				DecapVRF: c.config.DecapVRF, AuxRaw: c.config.AuxRaw, ArgumentLen: c.config.ArgumentLen,
			}}
		}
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
		if err == nil {
			c.advertisePending = false
		} else if errors.Is(err, cplane.ErrBeginRefused) {
			c.advertisePending, c.advertiseUnavailable = false, true
			c.log(cplane.LogInfo, "advertise unavailable; running without advertisements")
		} else {
			c.log(cplane.LogWarn, err.Error())
		}
	}
	if c.routes.Pending() && !c.headendUnavailable {
		if err := c.client.ApplyHeadendV4(c.headendEntries()); err != nil {
			if errors.Is(err, cplane.ErrBeginRefused) {
				c.headendUnavailable = true
				c.log(cplane.LogInfo, "headend unavailable; running without headend writes")
			} else {
				c.log(cplane.LogWarn, err.Error())
			}
		} else {
			c.routes.Applied()
			c.log(cplane.LogInfo, "declared headend")
		}
	}
}

// One forwarding entry per prefix. Keep all input paths, then choose one
// deterministically by RD, peer and ADD-PATH ID. This example does not implement
// BGP best-path selection; another plugin can choose its own policy here.
func (c *Controller) headendEntries() []cplane.HeadendEntry {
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
	entries := make([]cplane.HeadendEntry, 0, len(prefixes))
	for _, prefix := range prefixes {
		seg, ok := c.resolveSegment(prefix, chosen[prefix].route)
		if !ok {
			continue
		}
		entries = append(entries, cplane.HeadendEntry{TriggerPrefix: prefix, Segments: []string{seg}, VRF: c.config.HeadendVRF})
	}
	return entries
}

func (c *Controller) resolveSegment(prefix string, route cplane.Route) (string, bool) {
	if c.config.HeadendArgumentLen == 0 {
		return route.SRv6SID, true
	}
	base, err := netip.ParseAddr(route.SRv6SID)
	if err != nil {
		c.log(cplane.LogWarn, fmt.Sprintf("skipping %s: invalid SRv6 SID %q: %v", prefix, route.SRv6SID, err))
		return "", false
	}
	withArg, err := cplane.WithSIDArgument(base, route.SIDStructure, uint8(c.config.HeadendArgumentLen), c.config.HeadendArgument)
	if err != nil {
		c.log(cplane.LogWarn, fmt.Sprintf("skipping %s: %v", prefix, err))
		return "", false
	}
	return withArg.String(), true
}

// The example has no overlapping open transactions. In ABI 1 an optional kind
// that cannot begin is unavailable (e.g. a headend-only receiver has no sender
// capabilities). Once cleanup can begin, every failed commit stays retryable.
func (c *Controller) optionalCleanup(err error) bool {
	if err == nil || errors.Is(err, cplane.ErrBeginRefused) {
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
