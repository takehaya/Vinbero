// Package evpncontroller implements an optional IMET-gated static MAC policy.
// IMET presence is a policy prerequisite, not proof of reachability or an EVPN
// standard requirement. Only the existing single-homed, tag-zero profile is used.
package evpncontroller

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"slices"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/evpn"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

type operatorConfig struct {
	Context     string `json:"context"`
	Source      string `json:"source"`
	ObserveOnly *bool  `json:"observe_only"`
}

// CompositionClient receives the complete desired set for one controller.
type CompositionClient interface {
	ApplyComposition(cplane.Composition) error
}

// Controller owns one serially driven route view and retry revision.
type Controller struct {
	engine          *resolve.Engine
	plan            *resolve.Plan[evpn.RT2, evpn.RT3]
	source          netip.Addr
	observeOnly     bool
	client          CompositionClient
	log             func(cplane.LogLevel, string)
	handledRevision uint64
	// applied is the segments of each remote in the last set handed over,
	// the one dropAmbiguousRemotes keeps while a remote's RT2s disagree.
	applied map[string][]string
}

type peerKey struct {
	Remote netip.Addr
	Tag    uint32
}

// New configures the policy. Observation is the default; writing needs a client.
func New(input cplane.InputConfig, client CompositionClient, log func(cplane.LogLevel, string)) (*Controller, error) {
	var config operatorConfig
	decoder := json.NewDecoder(bytes.NewReader(input.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("operator config: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("operator config: expected one JSON object")
	}
	source, err := netip.ParseAddr(config.Source)
	if err != nil || !source.Is6() || source.Is4In6() || !source.IsGlobalUnicast() || source.Zone() != "" {
		return nil, fmt.Errorf("source must be a usable IPv6 address")
	}
	if config.Context == "" {
		return nil, fmt.Errorf("context is required")
	}
	view, err := routes.NewView(input, routes.Limits{})
	if err != nil {
		return nil, err
	}
	engine, err := resolve.NewEngine(view, resolve.Limits{})
	if err != nil {
		return nil, err
	}
	// RD identifies the NLRI, not the remote peer shared by the two route types.
	left := resolve.Field[evpn.RT2, peerKey]{Name: "RT2 peer", Get: func(r evpn.RT2) resolve.Value[peerKey] { return resolve.Known(peerKey{r.Remote, r.EthernetTag}) }}
	right := resolve.Field[evpn.RT3, peerKey]{Name: "RT3 peer", Get: func(r evpn.RT3) resolve.Value[peerKey] { return resolve.Known(peerKey{r.Remote, r.EthernetTag}) }}
	plan, err := resolve.Register(engine, resolve.Rule[evpn.RT2, evpn.RT3]{Name: "imet-gated-mac", Context: config.Context,
		Left: evpn.RT2Selector(), Right: evpn.RT3Selector(), Match: resolve.Equal(resolve.Left(left), resolve.Right(right)), Choose: resolve.Unique})
	if err != nil {
		return nil, err
	}
	observe := config.ObserveOnly == nil || *config.ObserveOnly
	if !observe && client == nil {
		return nil, fmt.Errorf("write mode requires a composition client")
	}
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	return &Controller{engine: engine, plan: plan, source: source, observeOnly: observe, client: client, log: log}, nil
}

// Update applies the batch and reconciles only a complete authorized view.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	results := c.engine.Update(events)
	c.reconcile()
	return results
}

// Tick retries the latest ready revision after a failed apply.
func (c *Controller) Tick(_ int64) { c.reconcile() }

func (c *Controller) reconcile() {
	status := c.engine.Status()
	if !status.Ready || status.Revision == c.handledRevision {
		return
	}
	for _, issue := range status.Issues {
		c.log(cplane.LogWarn, fmt.Sprintf("%s: %s: %s", issue.Rule, issue.Code, issue.Reason))
	}
	set := cplane.Composition{Revision: status.Revision}
	c.collect(&set)
	c.dropAmbiguousMACs(&set)
	c.dropAmbiguousRemotes(&set)
	if !c.observeOnly {
		if err := c.client.ApplyComposition(set); err != nil {
			c.log(cplane.LogWarn, fmt.Sprintf("revision %d apply failed: %v", set.Revision, err))
			return
		}
	}
	c.handledRevision = status.Revision
	c.recordApplied(set.EVPN)
	c.log(cplane.LogInfo, fmt.Sprintf("revision %d observe_only=%t static_macs=%d", set.Revision, c.observeOnly, len(set.EVPN)))
}

// collect appends one static MAC per matched pair in plan order.
func (c *Controller) collect(set *cplane.Composition) {
	c.plan.Range(func(pair resolve.Pair[evpn.RT2, evpn.RT3]) {
		// Validate the IMET service profile without installing a BUM flood peer.
		if _, err := evpn.BuildFlood(pair.Right, pair.Context, c.source); err != nil {
			c.log(cplane.LogWarn, "IMET: "+err.Error())
			return
		}
		entry, err := evpn.BuildStaticMAC(pair.Left, pair.Context, c.source)
		if err != nil {
			c.log(cplane.LogWarn, "MAC: "+err.Error())
			return
		}
		set.EVPN = append(set.EVPN, entry)
	})
}

// dropAmbiguousMACs keeps the first of identical duplicates and removes every
// claimant of a MAC whose copies differ.
func (c *Controller) dropAmbiguousMACs(set *cplane.Composition) {
	// Different RT2 NLRIs can claim one MAC. Keep conflicts sticky across every
	// claimant, coalesce identical outputs, and never pick a conflicting first row.
	first := map[string]int{}
	conflicts := map[string]bool{}
	for i, entry := range set.EVPN {
		at, exists := first[entry.MAC]
		if !exists {
			first[entry.MAC] = i
			continue
		}
		if !reflect.DeepEqual(set.EVPN[at], entry) {
			conflicts[entry.MAC] = true
		}
	}
	out := set.EVPN[:0]
	for i, entry := range set.EVPN {
		if first[entry.MAC] != i {
			continue
		}
		if conflicts[entry.MAC] {
			c.log(cplane.LogWarn, "ambiguous MAC: "+entry.MAC)
			continue
		}
		out = append(out, entry)
	}
	set.EVPN = out
}

// dropAmbiguousRemotes keeps one set of segments per remote source. When
// a remote's entries differ, as while a PE re-sends its RT2s with a new
// SID one by one, the entries with the segments last handed over for it
// stay and only the others are removed, so its MACs keep their static
// entries until the set agrees again. A remote with no such entry loses
// every entry. Each such remote is logged once per revision. The segments
// are this instance's memory: a new instance starts with none.
func (c *Controller) dropAmbiguousRemotes(set *cplane.Composition) {
	// One authorized context maps a remote source to one unicast reverse peer.
	// Remove every conflicting peer after MAC filtering so its invalid set
	// cannot prevent independent MAC withdrawals from reaching the host.
	first := map[string]int{}
	conflicts := map[string]bool{}
	held := map[string]bool{}
	for i, entry := range set.EVPN {
		if slices.Equal(c.applied[entry.RemoteSrc], entry.Segments) {
			held[entry.RemoteSrc] = true
		}
		at, exists := first[entry.RemoteSrc]
		if !exists {
			first[entry.RemoteSrc] = i
			continue
		}
		if !slices.Equal(set.EVPN[at].Segments, entry.Segments) {
			conflicts[entry.RemoteSrc] = true
		}
	}
	out := set.EVPN[:0]
	logged := map[string]bool{}
	for _, entry := range set.EVPN {
		if conflicts[entry.RemoteSrc] && (!held[entry.RemoteSrc] || !slices.Equal(c.applied[entry.RemoteSrc], entry.Segments)) {
			if !logged[entry.RemoteSrc] {
				c.log(cplane.LogWarn, "ambiguous remote peer: "+entry.RemoteSrc)
				logged[entry.RemoteSrc] = true
			}
			continue
		}
		out = append(out, entry)
	}
	set.EVPN = out
}

// recordApplied remembers the segments of each remote in a set handed over.
// After dropAmbiguousRemotes every entry of a remote has the same ones.
func (c *Controller) recordApplied(entries []cplane.EVPNForward) {
	applied := make(map[string][]string, len(entries))
	for _, entry := range entries {
		if _, done := applied[entry.RemoteSrc]; !done {
			applied[entry.RemoteSrc] = slices.Clone(entry.Segments)
		}
	}
	c.applied = applied
}
