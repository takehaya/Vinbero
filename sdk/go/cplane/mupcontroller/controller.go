// Package mupcontroller implements the shared GTP4 MUP route-composition controller.
package mupcontroller

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/mup"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

type operatorConfig struct {
	Context    string `json:"context"`
	Source     string `json:"source"`
	ArgsOffset *uint8 `json:"args_offset"`
	// DownlinkVRF is the VRF of the downlink headend entries
	// (mup.DownlinkContext.VRF). Absent is the global VRF.
	DownlinkVRF *string `json:"downlink_vrf"`
	ObserveOnly *bool   `json:"observe_only"`
}

// CompositionClient receives complete desired forwarding sets.
type CompositionClient interface {
	ApplyComposition(cplane.Composition) error
}

// Controller keeps the route view and retry state for one serially driven instance.
type Controller struct {
	engine      *resolve.Engine
	down        *resolve.Plan[mup.ST1, mup.ISD]
	up          *resolve.Plan[mup.ST2, mup.DSD]
	downContext mup.DownlinkContext
	observeOnly bool
	client      CompositionClient
	log         func(cplane.LogLevel, string)
	// scope bounds what a controller with a client writes; leftOut holds
	// the keys the last revision left out for it.
	scope   outputScope
	leftOut map[string]bool
	// Only successful writes (or previews) advance this revision. Failed writes
	// are rebuilt from the current ready view on the next event or tick.
	handledRevision uint64
	accepted        cplane.Composition
}

// New configures one controller. A nil client permits observation only.
// grants is what the registration granted (guest.Grants in WASM). A
// controller with a client leaves out of its composition the sessions
// whose entries the grants, or the context's MUP output scope in input, do
// not allow, since the host refuses a composition holding any of them, and
// refuses a downlink_vrf the grants do not hold. A controller without a
// client writes nothing, so it does not read grants and counts every
// buildable entry.
func New(input cplane.InputConfig, grants cplane.Grants, client CompositionClient, log func(cplane.LogLevel, string)) (*Controller, error) {
	var config operatorConfig
	d := json.NewDecoder(bytes.NewReader(input.Payload))
	d.DisallowUnknownFields()
	if err := d.Decode(&config); err != nil {
		return nil, fmt.Errorf("operator config: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("operator config: expected one JSON object")
	}
	source, err := netip.ParseAddr(config.Source)
	if err != nil || !source.Is6() || source.Is4In6() || source.IsUnspecified() || source.IsMulticast() || source.Zone() != "" {
		return nil, fmt.Errorf("source must be a usable IPv6 outer source address")
	}
	if config.Context == "" || config.ArgsOffset == nil || *config.ArgsOffset > 7 {
		return nil, fmt.Errorf("context and explicit args_offset (0..7) are required")
	}
	downlinkVRF, err := resolveDownlinkVRF(config.DownlinkVRF, grants, client != nil)
	if err != nil {
		return nil, err
	}
	v, err := routes.NewView(input, routes.Limits{})
	if err != nil {
		return nil, err
	}
	engine, err := resolve.NewEngine(v, resolve.Limits{})
	if err != nil {
		return nil, err
	}
	rank := resolve.LongestPrefix(resolve.Right(mup.ISDPrefix))
	down, err := resolve.Register(engine, resolve.Rule[mup.ST1, mup.ISD]{
		Name: "downlink", Context: config.Context,
		Left: mup.ST1Selector(), Right: mup.ISDSelector(),
		Match: resolve.Contains(resolve.Right(mup.ISDPrefix), resolve.Left(mup.ST1Endpoint)),
		Rank:  &rank, Choose: resolve.Unique,
	})
	if err != nil {
		return nil, err
	}
	up, err := resolve.Register(engine, resolve.Rule[mup.ST2, mup.DSD]{
		Name: "uplink", Context: config.Context,
		Left: mup.ST2Selector(), Right: mup.DSDSelector(),
		Match:  resolve.Equal(resolve.Left(mup.ST2DirectSegment), resolve.Right(mup.DSDDirectSegment)),
		Choose: resolve.Unique,
	})
	if err != nil {
		return nil, err
	}
	observeOnly := config.ObserveOnly == nil || *config.ObserveOnly
	if !observeOnly && client == nil {
		return nil, fmt.Errorf("write mode requires a composition client")
	}
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	return &Controller{engine: engine, down: down, up: up,
		downContext: mup.DownlinkContext{Source: source, ArgsOffset: *config.ArgsOffset, VRF: downlinkVRF},
		observeOnly: observeOnly, client: client, log: log,
		scope: newOutputScope(input, config.Context, grants)}, nil
}

// resolveDownlinkVRF checks the configured downlink VRF. Absent is the
// global VRF; an empty name is refused rather than read as global, so a
// typo does not pass for the default. A controller with a client also needs
// a VRF other than the global one in the grants: the host refuses a
// composition with a headend entry in any other VRF, and grants are fixed
// for an instance, so every downlink would be left out of every revision.
// The name must also be an existing VRF; the host refuses the whole
// composition until it exists.
func resolveDownlinkVRF(configured *string, grants cplane.Grants, writes bool) (string, error) {
	if configured == nil {
		return "", nil
	}
	vrf := *configured
	if vrf == "" {
		return "", fmt.Errorf("downlink_vrf must not be empty; omit it for the global VRF")
	}
	if writes && vrf != "global" && !slices.Contains(grants.VRFs, vrf) {
		granted := "none"
		if len(grants.VRFs) > 0 {
			granted = strings.Join(grants.VRFs, ", ")
		}
		return "", fmt.Errorf("downlink_vrf %s is outside the registration's VRFs (%s)", vrf, granted)
	}
	return vrf, nil
}

// Update applies a batch and reconciles the latest complete route view.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	results := c.engine.Update(events)
	c.reconcile()
	return results
}

// Tick retries a pending revision when no route event arrives.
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
	c.down.Range(func(pair resolve.Pair[mup.ST1, mup.ISD]) {
		entry, err := mup.BuildDownlink(pair, c.downContext)
		if err != nil {
			c.log(cplane.LogWarn, "downlink: "+err.Error())
			return
		}
		set.Headends = append(set.Headends, entry)
	})
	c.up.Range(func(pair resolve.Pair[mup.ST2, mup.DSD]) {
		entry, err := mup.BuildUplink(pair, c.downContext.Source)
		if err != nil {
			c.log(cplane.LogWarn, "uplink: "+err.Error())
			return
		}
		set.Uplinks = append(set.Uplinks, entry)
	})
	// Every uplink also claims its endpoint /32 in the headend map. Record
	// all raw claims before reducing either list so ambiguity stays sticky.
	gates := map[string]bool{}
	for _, u := range set.Uplinks {
		gates[u.Endpoint+"/32"] = true
	}
	conflicts := map[string]bool{}
	for _, h := range set.Headends {
		k := h.Entry.TriggerPrefix
		if gates[k] && !conflicts[k] {
			conflicts[k] = true
			c.log(cplane.LogWarn, "ambiguous forwarding key: "+k)
		}
	}
	set.Headends = slices.DeleteFunc(set.Headends, func(h cplane.ForwardingHeadend) bool {
		return conflicts[h.Entry.TriggerPrefix]
	})
	set.Uplinks = slices.DeleteFunc(set.Uplinks, func(u cplane.MUPUplink) bool {
		return conflicts[u.Endpoint+"/32"]
	})
	set.Headends = unambiguousOutputs(set.Headends, headendKey, c.log)
	set.Uplinks = unambiguousOutputs(set.Uplinks, uplinkKey, c.log)
	if c.client != nil {
		c.dropOutOfScope(&set)
	}
	if !c.observeOnly {
		if err := c.apply(set); err != nil {
			c.log(cplane.LogWarn, fmt.Sprintf("revision %d apply failed: %v", set.Revision, err))
			return
		}
	}
	c.handledRevision = status.Revision
	c.log(cplane.LogInfo, fmt.Sprintf("revision %d observe_only=%t headends=%d uplinks=%d out_of_scope=%d", set.Revision, c.observeOnly, len(set.Headends), len(set.Uplinks), len(c.leftOut)))
}

// This controller has one downlink VRF and one host-resolved MUP instance.
func headendKey(h cplane.ForwardingHeadend) string { return h.Entry.TriggerPrefix }

func uplinkKey(u cplane.MUPUplink) string {
	return fmt.Sprintf("%s/%d/%d", u.Endpoint, u.TEID, u.TEIDBits)
}

// A refused composition keeps the old forwarding. Submit withdrawals as
// a separate composition, keeping the old values for keys still wanted.
// Return the original error so the next tick retries the complete revision.
func (c *Controller) apply(set cplane.Composition) error {
	err := c.client.ApplyComposition(set)
	if cplane.Accepted(err) {
		c.accepted = set
		return nil
	}
	old := c.accepted
	keep := cplane.Composition{
		Revision: set.Revision,
		Headends: retained(old.Headends, set.Headends, headendKey),
		Uplinks:  retained(old.Uplinks, set.Uplinks, uplinkKey),
	}
	if len(keep.Headends) == len(old.Headends) && len(keep.Uplinks) == len(old.Uplinks) {
		return err
	}
	if cplane.Accepted(c.client.ApplyComposition(keep)) {
		c.accepted = keep
	}
	return err
}

func retained[T any](old, next []T, key func(T) string) []T {
	wanted := make(map[string]bool, len(next))
	for _, entry := range next {
		wanted[key(entry)] = true
	}
	var keep []T
	for _, entry := range old {
		if wanted[key(entry)] {
			keep = append(keep, entry)
		}
	}
	return keep
}

// Different NLRIs can build the same forwarding key. Preserve result order,
// coalesce identical outputs and omit every value for a conflicting key.
func unambiguousOutputs[T any](entries []T, key func(T) string, log func(cplane.LogLevel, string)) []T {
	first := map[string]int{}
	conflicts := map[string]bool{}
	for i, entry := range entries {
		k := key(entry)
		if at, ok := first[k]; ok {
			if !conflicts[k] && !reflect.DeepEqual(entries[at], entry) {
				conflicts[k] = true
				log(cplane.LogWarn, "ambiguous forwarding key: "+k)
			}
		} else {
			first[k] = i
		}
	}
	out := entries[:0]
	for i, entry := range entries {
		k := key(entry)
		if !conflicts[k] && first[k] == i {
			out = append(out, entry)
		}
	}
	return out
}
