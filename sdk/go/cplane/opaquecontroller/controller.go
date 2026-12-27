package opaquecontroller

import (
	"errors"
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

	// An advertisement or headend set that failed stays owed and is
	// declared again at the next Update or Tick, until the host applies
	// it. The local SID is declared again at each Tick until its
	// allocation event arrives: a declaration refused after configure, or
	// an event the host could not queue, is otherwise never repeated. A
	// declaration the host refuses to open is not retried: the host does
	// that for a kind the registration does not grant or the daemon
	// cannot provide.
	localOwed   bool
	advOwed     bool
	headendOwed bool
	failing     declKind
}

// declKind names one kind of declaration, to say its failure once.
type declKind uint8

const (
	declLocalSID declKind = 1 << iota
	declAdvertise
	declHeadend
)

// New validates data against grants, declares the local parameterized SID when
// configured for origination, and returns a ready Controller. When only
// one direction can run, it warns once and clears the other direction.
//
// A declaration that fails later is retried from Tick, so register the plugin
// with a tick interval.
//
// A kind the registration grants but the configuration does not use is
// declared empty, advertisements before the local SID they name: an earlier
// instance under the same name may have declared it, and the host keeps an
// instance's sets until the plugin replaces them.
func New(data []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	cfg, err := parseConfig(data, grants)
	if err != nil {
		return nil, err
	}
	if len(cfg.unknown) > 0 {
		log(cplane.LogWarn, "opaquecontroller: ignoring unknown configuration keys: "+someOf(cfg.unknown))
	}
	if len(cfg.clipped) > 0 {
		log(cplane.LogWarn, "opaquecontroller: receive prefixes outside the granted headend prefixes: "+someOf(cfg.clipped))
	}
	wantLocal := cfg.allocates(grants)
	c := &Controller{
		cfg:       cfg,
		grants:    grants,
		client:    client,
		log:       log,
		view:      cplane.NewOpaqueRouteView(),
		wantLocal: wantLocal,
		localOwed: wantLocal,
		canAdv:    cfg.advertises(grants),
		// With no receive prefix left the headend set is still declared,
		// empty, so the headends of an earlier instance under the same
		// name are removed.
		canHeadend: hasCap(grants, cplane.CapabilityHeadend),
	}
	if err := c.checkDirections(); err != nil {
		return nil, err
	}
	if !c.canAdv && hasCap(grants, cplane.CapabilityAdvertise) {
		if err := ignoreRefused(c.client.ApplyAdvertise(nil)); err != nil {
			return nil, fmt.Errorf("opaquecontroller: withdraw advertisements: %w", err)
		}
	}
	if c.wantLocal {
		if err := c.client.ApplyLocalSIDs(c.localSIDs()); err != nil {
			return nil, fmt.Errorf("opaquecontroller: declare local sid: %w", err)
		}
	} else if hasCap(grants, cplane.CapabilityLocalSID) {
		if err := ignoreRefused(c.client.ApplyLocalSIDs(nil)); err != nil {
			return nil, fmt.Errorf("opaquecontroller: release local sid: %w", err)
		}
	}
	return c, nil
}

// Leave empty declarations enabled so a replacement clears stale routes.
func (c *Controller) checkDirections() error {
	receive := c.canHeadend && len(c.cfg.receive) > 0
	var rx, tx error
	if receive {
		rx = checkReceive(c.cfg, c.grants)
	}
	if c.canAdv {
		tx = checkAdvertise(c.cfg, c.grants, c.log)
	}
	if (!receive || rx != nil) && (!c.canAdv || tx != nil) {
		if len(c.cfg.invalid) > 0 {
			return errors.Join(rx, tx, errors.New(someOf(c.cfg.invalid)))
		}
		return errors.Join(rx, tx)
	}
	if len(c.cfg.invalid) > 0 {
		c.log(cplane.LogWarn, "ignoring invalid prefixes: "+someOf(c.cfg.invalid))
	}
	if rx != nil {
		c.log(cplane.LogWarn, "headends disabled: "+rx.Error())
		c.cfg.receive = nil
	}
	if tx != nil {
		c.log(cplane.LogWarn, "advertisements disabled: "+tx.Error())
		c.canAdv = false
	}
	return nil
}

func (c *Controller) localSIDs() []cplane.LocalSID {
	return []cplane.LocalSID{{
		Name:        c.cfg.LocalSIDName,
		Locator:     c.cfg.Locator,
		Slot:        c.cfg.EndpointSlot,
		ArgumentLen: c.cfg.ArgumentLen,
	}}
}

// ignoreRefused drops ErrBeginRefused from clearing a kind: the host refuses
// to open a declaration of a kind the registration does not grant, and then
// there is nothing of that kind to clear.
func ignoreRefused(err error) error {
	// Accepted with a withdrawal the host retries on its own, the empty
	// set stands as well.
	if cplane.Accepted(err) || errors.Is(err, cplane.ErrBeginRefused) {
		return nil
	}
	return err
}

// Update ingests a host EventBatch and reconciles advertisements and headend
// entries.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	for _, ev := range events {
		if ev.Kind != cplane.EventLocalSID || ev.LocalSID.Name != c.cfg.LocalSIDName {
			continue
		}
		if ev.LocalSID.SID != "" {
			c.localOwed = false
		}
		if c.localSID != ev.LocalSID.SID {
			c.localSID = ev.LocalSID.SID
			c.advOwed = c.canAdv
		}
	}
	if c.view.Apply(events) && c.canHeadend {
		c.headendOwed = true
	}
	c.declareOwed()
	return nil
}

// Tick declares again what the host has not applied yet.
func (c *Controller) Tick(_ int64) {
	if c.localOwed {
		c.declareLocalSID()
	}
	c.declareOwed()
}

func (c *Controller) declareOwed() {
	if c.advOwed {
		c.reconcileAdvertise()
	}
	// Headends wait for the BGP replay to end, whatever is owed.
	if c.headendOwed && c.view.Replayed() {
		c.reconcileHeadend()
	}
}

func (c *Controller) declareLocalSID() {
	if err := c.client.ApplyLocalSIDs(c.localSIDs()); err != nil {
		c.localOwed = !errors.Is(err, cplane.ErrBeginRefused)
		c.failed(declLocalSID, "opaquecontroller local sid: "+err.Error())
		return
	}
	c.applied(declLocalSID)
}

// failed logs a failed declaration, at warning level the first time since
// the kind last applied and at debug level while it keeps being retried.
func (c *Controller) failed(kind declKind, msg string) {
	level := cplane.LogWarn
	if c.failing&kind != 0 {
		level = cplane.LogDebug
	}
	c.failing |= kind
	c.log(level, msg)
}

func (c *Controller) applied(kind declKind) { c.failing &^= kind }

func (c *Controller) reconcileAdvertise() {
	if c.localSID == "" {
		c.advOwed = false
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
			// parseConfig accepted only IPv4 prefixes, so a retry would fail the same way.
			c.log(cplane.LogError, err.Error())
			c.advOwed = false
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
	// Accepted with routes waiting, the declaration stands: the host
	// advertises them once they can go out.
	if err := c.client.ApplyAdvertise(routes); !cplane.Accepted(err) {
		c.advOwed = !errors.Is(err, cplane.ErrBeginRefused)
		c.failed(declAdvertise, "opaquecontroller advertise: "+err.Error())
		return
	}
	c.advOwed = false
	c.applied(declAdvertise)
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
		c.headendOwed = !errors.Is(err, cplane.ErrBeginRefused)
		c.failed(declHeadend, "opaquecontroller headend_v4: "+err.Error())
		return
	}
	c.headendOwed = false
	c.applied(declHeadend)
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
		withArg, err := cplane.WithSIDArgument(sidAddr, r.SIDStructure, sessionArgBits, uint64(sess.SessionArg))
		if err != nil {
			c.log(cplane.LogWarn, "opaquecontroller WithSIDArgument: "+err.Error())
			return cplane.HeadendEntry{}, false
		}
		targetSID = withArg
	}
	if !cplane.IsSRv6NodeAddr(targetSID) {
		return cplane.HeadendEntry{}, false
	}
	return cplane.HeadendEntry{
		TriggerPrefix: sess.Prefix.String(),
		Segments:      []string{targetSID.String()},
		SrcAddr:       c.cfg.HeadendSrcAddr,
		VRF:           c.cfg.ReceiveVRF,
	}, true
}
