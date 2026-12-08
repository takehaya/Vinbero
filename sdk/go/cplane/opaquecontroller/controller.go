package opaquecontroller

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// Controller drives origination and reception for a custom opaque BGP family
// carrying per-session SRv6 SID arguments inside the NLRI.
type Controller struct {
	cfg    Config
	grants cplane.Grants
	client *cplane.Client
	log    func(cplane.LogLevel, string)

	view       *cplane.OpaqueRouteView
	localSID   string
	wantLocal  bool
	canHeadend bool
	canAdv     bool
}

// New validates data against grants, declares the local parameterized SID when
// configured for origination, and returns a ready Controller.
func New(data []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	cfg, err := parseConfig(data, grants)
	if err != nil {
		return nil, err
	}
	c := &Controller{
		cfg:        cfg,
		grants:     grants,
		client:     client,
		log:        log,
		view:       cplane.NewOpaqueRouteView(),
		wantLocal:  len(cfg.Sessions) > 0 && cfg.Locator != "" && cfg.EndpointSlot != 0 && hasCap(grants, cplane.CapabilityLocalSID),
		canAdv:     len(cfg.Sessions) > 0 && hasCap(grants, cplane.CapabilityAdvertise),
		canHeadend: hasCap(grants, cplane.CapabilityHeadend) && len(cfg.receive) > 0,
	}
	if c.wantLocal {
		if err := c.client.ApplyLocalSIDs([]cplane.LocalSID{{
			Name:        cfg.LocalSIDName,
			Locator:     cfg.Locator,
			Slot:        cfg.EndpointSlot,
			ArgumentLen: cfg.ArgumentLen,
		}}); err != nil {
			return nil, fmt.Errorf("opaquecontroller: declare local sid: %w", err)
		}
	}
	return c, nil
}

// Update ingests a host EventBatch and reconciles advertisements and headend
// entries.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	sidUpdated := false
	for _, ev := range events {
		if ev.Kind == cplane.EventLocalSID && ev.LocalSID.Name == c.cfg.LocalSIDName {
			if c.localSID != ev.LocalSID.SID {
				c.localSID = ev.LocalSID.SID
				sidUpdated = true
			}
		}
	}
	if sidUpdated && c.canAdv {
		c.reconcileAdvertise()
	}
	if c.view.Apply(events) && c.view.Replayed() && c.canHeadend {
		c.reconcileHeadend()
	}
	return nil
}

// Tick satisfies the guest.Handlers Tick signature.
func (c *Controller) Tick(_ int64) {}

func (c *Controller) reconcileAdvertise() {
	if c.localSID == "" {
		return
	}
	routes := make([]cplane.AdvertisedRoute, 0, len(c.cfg.Sessions))
	for _, sess := range c.cfg.Sessions {
		nlri, err := EncodeSliceSessionNLRI(SliceSessionNLRI{
			Prefix:     sess.prefix,
			QFI:        sess.QFI,
			SessionArg: sess.SessionArg,
		})
		if err != nil {
			c.log(cplane.LogError, err.Error())
			return
		}
		routes = append(routes, cplane.AdvertisedRoute{
			Family:           c.cfg.Family,
			VRF:              c.cfg.VRF,
			SRv6SID:          c.localSID,
			EndpointBehavior: c.cfg.Behavior,
			NextHop:          c.cfg.NextHop,
			OpaqueNLRI:       nlri,
		})
	}
	if err := c.client.ApplyAdvertise(routes); err != nil {
		c.log(cplane.LogWarn, "opaquecontroller advertise: "+err.Error())
	}
}

func (c *Controller) reconcileHeadend() {
	byPrefix := make(map[string]cplane.HeadendEntry)
	for _, r := range c.view.Routes() {
		if r.Family != c.cfg.Family {
			continue
		}
		if c.cfg.Behavior != 0 && r.EndpointBehavior != c.cfg.Behavior {
			continue
		}
		entry, ok := c.buildHeadendEntry(r)
		if !ok {
			continue
		}
		byPrefix[entry.TriggerPrefix] = entry
	}
	keys := make([]string, 0, len(byPrefix))
	for k := range byPrefix {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	entries := make([]cplane.HeadendEntry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, byPrefix[k])
	}
	if err := c.client.ApplyHeadendV4(entries); err != nil {
		c.log(cplane.LogWarn, "opaquecontroller headend_v4: "+err.Error())
	}
}

func (c *Controller) buildHeadendEntry(r cplane.Route) (cplane.HeadendEntry, bool) {
	sess, err := DecodeSliceSessionNLRI(r.OpaqueNLRI)
	if err != nil || !c.cfg.allowsReceive(sess.Prefix) {
		return cplane.HeadendEntry{}, false
	}
	sidAddr, err := netip.ParseAddr(r.SRv6SID)
	if err != nil || !sidAddr.Is6() {
		return cplane.HeadendEntry{}, false
	}
	targetSID := sidAddr
	if r.SIDStructure.ArgumentLen > 0 {
		withArg, err := cplane.WithSIDArgument(sidAddr, r.SIDStructure, 32, uint64(sess.SessionArg))
		if err != nil {
			c.log(cplane.LogWarn, "opaquecontroller WithSIDArgument: "+err.Error())
			return cplane.HeadendEntry{}, false
		}
		targetSID = withArg
	}
	return cplane.HeadendEntry{
		TriggerPrefix: sess.Prefix.String(),
		Segments:      []string{targetSID.String()},
		SrcAddr:       c.cfg.HeadendSrcAddr,
		VRF:           c.cfg.ReceiveVRF,
	}, true
}
