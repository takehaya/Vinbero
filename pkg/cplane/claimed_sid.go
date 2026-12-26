package cplane

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// tentativeClaimView pins the set of behavior claims ResolveClaimedVRFSID
// exposes for one plugin while Manager.Register is in flight. On the receive
// side, acquirePluginClaims reserves union(previousClaims, reg.Behaviors)
// during build and dropped-claim export withdrawal so dropped codepoints stay
// withheld from built-ins across fallible build/withdrawal steps, then
// switches raw claims to reg.Behaviors immediately before subscribePlugin (as
// required by TestFailedRegistrationRestoresBuiltinLiveClaims; restoreClaims
// retracts inbound built-in routes via RefreshBuiltinClaims if subscribe
// fails). Throughout, tentativeClaimView keeps ResolveClaimedVRFSID from
// exposing newly added claims or reviving an inactive/dead plugin until
// PruneOutOfScope succeeds.
type tentativeClaimView struct {
	plugin string
	claims []uint16
}

// BehaviorHolders reports which plugin holds a claimed endpoint behavior.
// The demux's ClaimRegistry satisfies it. It is separate from BehaviorClaims
// because a registry that only records claims is still usable: the daemon
// then cannot tell whose SID serves a VRF bound to a claimed behavior, and
// ResolveClaimedVRFSID answers no. HolderOf is called with the manager's
// lock held, so it must not call back into the manager.
type BehaviorHolders interface {
	HolderOf(codepoint uint16) (string, bool)
}

func (m *Manager) rawClaims() BehaviorClaims {
	if nc, ok := m.claims.(notifyingClaims); ok {
		return nc.BehaviorClaims
	}
	return m.claims
}

func (m *Manager) setTentativeClaims(plugin string, claims []uint16) {
	m.mu.Lock()
	m.tentativeClaims = &tentativeClaimView{
		plugin: plugin,
		claims: slices.Clone(claims),
	}
	m.mu.Unlock()
}

func (m *Manager) clearTentativeClaims() {
	m.mu.Lock()
	m.tentativeClaims = nil
	m.mu.Unlock()
}

func (m *Manager) notifyClaimedSIDChange(vrfName string, behaviors []uint16) error {
	if m.onClaimedSIDChange == nil {
		return nil
	}
	return m.onClaimedSIDChange(vrfName, behaviors)
}

func intersectCodepoints(a, b []uint16) []uint16 {
	var out []uint16
	for _, cp := range a {
		if slices.Contains(b, cp) {
			out = append(out, cp)
		}
	}
	return out
}

func unionCodepoints(a, b []uint16) []uint16 {
	out := make([]uint16, 0, len(a)+len(b))
	for _, cp := range a {
		if !slices.Contains(out, cp) {
			out = append(out, cp)
		}
	}
	for _, cp := range b {
		if !slices.Contains(out, cp) {
			out = append(out, cp)
		}
	}
	return out
}

// claimedHolderOf returns the running plugin that holds behavior, as the
// registry answers. While a registration of that plugin is in flight, only
// the claims its tentative view exposes count for it. The registry is asked
// under m.mu, the lock the tentative view changes under, so the answer and
// the view belong to one moment: a registration commits its claims to the
// registry before it drops the view.
func (m *Manager) claimedHolderOf(holders BehaviorHolders, behavior uint16) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name, ok := holders.HolderOf(behavior)
	if !ok {
		return "", false
	}
	if tv := m.tentativeClaims; tv != nil && tv.plugin == name && !slices.Contains(tv.claims, behavior) {
		return "", false
	}
	p, running := m.plugins[name]
	if !running || p.isDead() {
		return "", false
	}
	return name, true
}

func (m *Manager) isPluginLive(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.plugins[name]
	return ok && !p.isDead()
}

func (m *Manager) notifyPluginClaimsOffline(name string) {
	if m.claims == nil {
		return
	}
	if behaviors := slices.Clone(m.claims.Claims(name)); len(behaviors) > 0 {
		_ = m.notifyClaimedSIDChange("", behaviors)
	}
}

// markPluginDead stops a plugin the host gave up restarting. A plugin with
// an input policy is fenced and its owner's state removed (dead.go); a
// failed removal is retried by its worker's timer, and the plugin shows
// cleanup pending until then. It runs on the plugin's worker goroutine
// (instanceFailed from the worker's onFail), where every guest call of the
// plugin runs. The mark is published after the fence, which waits for a
// host operation holding the apply lock (a binding reconcile), so nothing
// of the plugin applies once it shows dead.
//
// The death is the generation's (lifecycle.go), recorded once: a second
// mark moves nothing. A generation that does not hold the owner yet
// removes nothing here.
func (m *Manager) markPluginDead(p *plugin) { m.markPluginDeadOf(p, "") }

// markPluginDeadOf is markPluginDead with the cause the plugin shows as its
// input fault (PluginOps.die).
func (m *Manager) markPluginDeadOf(p *plugin, fault string) {
	if p.ops.die(fault) == deathOfHolder {
		m.afterHolderDeath(p)
	}
}

// afterHolderDeath withdraws the VRF routes advertised towards a dead
// holder's SIDs, before the SIDs are removed, and runs the removal it owes.
func (m *Manager) afterHolderDeath(p *plugin) {
	m.notifyPluginClaimsOffline(p.name)
	_ = p.ops.cleanupDead()
}

// withdrawDroppedClaims withdraws VRF auto-export routes for behaviors dropped
// by an in-place upgrade before switching raw receive-side claims or
// subscribing the replacement. If the previous registration is no longer live
// (absent or died asynchronously during build), tentativeClaims is pinned to
// nil so even kept claims stay hidden until PruneOutOfScope succeeds.
func (m *Manager) withdrawDroppedClaims(
	ctx context.Context,
	reg Registration,
	p *plugin,
	previousClaims []uint16,
) error {
	if m.claims == nil {
		return nil
	}
	kept := intersectCodepoints(previousClaims, reg.Behaviors)
	dropped := droppedCodepoints(previousClaims, reg.Behaviors)
	if m.isPluginLive(reg.Name) {
		m.setTentativeClaims(reg.Name, kept)
	} else {
		m.setTentativeClaims(reg.Name, nil)
	}
	if len(dropped) == 0 || m.onClaimedSIDChange == nil {
		return nil
	}
	if err := m.onClaimedSIDChange("", dropped); err != nil {
		m.teardown(ctx, p)
		m.restoreClaims(reg.Name, previousClaims)
		return fmt.Errorf("cplane: withdraw routes for dropped behaviors of %q: %w", reg.Name, err)
	}
	return nil
}

// exposeCommittedClaims publishes the new generation's claims to
// ResolveClaimedVRFSID after PruneOutOfScope succeeds and triggers export
// reconciliation whenever new behaviors were added or the plugin transitioned
// from absent/dead to live (covering fresh registrations, restores, and
// recoveries after failPrune).
func (m *Manager) exposeCommittedClaims(previousClaims, nextClaims []uint16, wasInactive bool) {
	m.clearTentativeClaims()
	if wasInactive || len(droppedCodepoints(nextClaims, previousClaims)) > 0 {
		_ = m.notifyClaimedSIDChange("", nil)
	}
}

// ResolveClaimedVRFSID returns the service SID a plugin serves vrfName with
// under behavior, and the SID Structure installed for it. It is what the
// VRF auto-advertise path asks for a binding whose endpoint behavior is a
// plugin's codepoint rather than the built-in End.DT4 / End.DT6.
//
// ok is true only when the plugin that currently holds the claim on behavior
// is running and holds exactly one local SID that decapsulates into vrfName,
// takes no argument and is serving: its dispatch entry is installed and its
// endpoint slot holds a program. Everything else is no: an unclaimed
// behavior, a plugin that has not declared its SID yet or whose SID is being
// replaced or removed, a SID with an argument (its bare address names no
// complete SID), a SID no peer can send to (link-local, loopback,
// multicast), and two serving candidate SIDs -- nothing ties a SID to one
// of a plugin's behaviors, so choosing between them would be a guess. A
// candidate that is not serving, or that no peer can send to, does not count
// towards that ambiguity. The
// caller advertises nothing on no, which keeps a VRF-local prefix from being
// originated towards a SID that would not deliver it.
//
// It takes only the manager's, the claim registry's and the local-SID
// tracker's own short locks, so it may be called while a reconcile is in
// progress.
func (m *Manager) ResolveClaimedVRFSID(vrfName string, behavior uint16) (netip.Addr, bgp.SIDStructure, bool) {
	sid, st, ok, _ := m.ResolveClaimedVRFSIDChecked(vrfName, behavior)
	return sid, st, ok
}

// ResolveClaimedVRFSIDChecked is like ResolveClaimedVRFSID, but also reports a
// non-nil error when verifying the live BPF dispatch entry failed due to a
// transient map-read error (as opposed to the SID being absent or unclaimed).
// On error, ok is false so callers fail closed while scheduling a retry.
func (m *Manager) ResolveClaimedVRFSIDChecked(vrfName string, behavior uint16) (netip.Addr, bgp.SIDStructure, bool, error) {
	holders, ok := m.claims.(BehaviorHolders)
	if !ok || vrfName == "" || behavior == 0 {
		return netip.Addr{}, bgp.SIDStructure{}, false, nil
	}
	name, held := m.claimedHolderOf(holders, behavior)
	if !held {
		return netip.Addr{}, bgp.SIDStructure{}, false, nil
	}
	return m.localSIDs.decapSIDChecked(bpf.OwnerPluginBundle(name), vrfName, behavior)
}

// DecapSID returns the one serving SID owner holds that decapsulates into
// vrfName, takes no argument and is a global-scope IPv6 unicast address. A SID is serving when its install has
// completed and is not being undone, its dispatch entry is present in
// sid_function_map, and its endpoint PROG_ARRAY slot holds a loaded XDP
// program. ok is false when owner holds no such SID or several.
func (l *LocalSIDSet) DecapSID(owner bpf.OwnerTag, vrfName string) (netip.Addr, bgp.SIDStructure, bool) {
	sid, st, ok, _ := l.DecapSIDChecked(owner, vrfName)
	return sid, st, ok
}

// DecapSIDChecked is like DecapSID, returning a non-nil error when the
// endpoint slot or the live BPF dispatch entry could not be read. A failed
// read is not evidence that the SID stopped forwarding, so the caller can
// tell it from a definite no and retry.
func (l *LocalSIDSet) DecapSIDChecked(owner bpf.OwnerTag, vrfName string) (netip.Addr, bgp.SIDStructure, bool, error) {
	return l.decapSIDChecked(owner, vrfName, 0)
}

// A VRF binding can also originate the plugin's SID. Apply the same
// codepoint rule as for a plugin-originated advertisement.
func (l *LocalSIDSet) decapSIDChecked(owner bpf.OwnerTag, vrfName string, behavior uint16) (netip.Addr, bgp.SIDStructure, bool, error) {
	if vrfName == "" {
		return netip.Addr{}, bgp.SIDStructure{}, false, nil
	}
	l.mu.Lock()
	var candidates []AllocatedSID
	for _, got := range l.live[owner] {
		if got.stranded || !decapCandidate(got, vrfName) {
			continue
		}
		candidates = append(candidates, got)
	}
	// A held drain still serves its name: the name has no installed SID.
	for _, got := range l.draining[owner] {
		if got.drain.phase.answers() && !got.stranded && decapCandidate(got, vrfName) {
			candidates = append(candidates, got)
		}
	}
	slotReady := l.slotReady
	l.mu.Unlock()
	slices.SortFunc(candidates, func(a, b AllocatedSID) int { return strings.Compare(a.Name, b.Name) })

	// The data-plane checks run per candidate, outside mu: a candidate whose
	// slot is empty or whose dispatch entry is gone is not a second choice.
	var found AllocatedSID
	serving := 0
	var readErr error
	for _, got := range candidates {
		ok, err := l.decapSIDServing(owner, got, slotReady)
		if err != nil {
			if readErr == nil {
				readErr = err
			}
			continue
		}
		if !ok {
			continue
		}
		if serving++; serving > 1 {
			return netip.Addr{}, bgp.SIDStructure{}, false, nil
		}
		found = got
	}
	// An unreadable candidate might be serving, which would make the answer
	// ambiguous: fail closed with the error so the caller retries.
	if readErr != nil {
		return netip.Addr{}, bgp.SIDStructure{}, false, readErr
	}
	if serving == 0 || (found.csidFlavor == CSIDFlavorNext && isStandardCSIDBehavior(behavior)) {
		return netip.Addr{}, bgp.SIDStructure{}, false, nil
	}
	return found.SID, found.Structure, true, nil
}

// decapCandidate reports whether got can be the service SID of vrfName's
// routes: it decapsulates into vrfName, takes no argument, and is an address
// a peer can send to. A SID minted from a locator such as fe80:1:1::/48 is
// not: the route encoder refuses it (bgp.ValidateSRv6SID) on every attempt,
// so answering with it would only make the exporter fail and retry.
func decapCandidate(got AllocatedSID, vrfName string) bool {
	if got.decapVRF != vrfName || got.argumentLen != 0 {
		return false
	}
	_, err := bgp.ValidateSRv6SID(got.SID.String())
	return err == nil
}

// decapSIDServing reports whether got's endpoint slot holds a program and its
// dispatch entry is installed as recorded. A non-nil error is a failed read.
func (l *LocalSIDSet) decapSIDServing(owner bpf.OwnerTag, got AllocatedSID, slotReady func(uint32) (bool, error)) (bool, error) {
	if slotReady != nil {
		ready, err := slotReady(got.slot)
		if err != nil {
			return false, fmt.Errorf("local sid %q: read endpoint slot %d: %w", got.Name, got.slot, err)
		}
		if !ready {
			return false, nil
		}
	}
	return l.verifyLiveDispatch(owner, got)
}

func (l *LocalSIDSet) verifyLiveDispatch(owner bpf.OwnerTag, found AllocatedSID) (bool, error) {
	if l.sids == nil {
		return true, nil
	}
	prefix := found.dispatchPrefix()
	actual, owned, err := l.sids.GetSidFunctionOwner(prefix)
	if err != nil {
		return false, err
	}
	if owned && actual != owner {
		return false, nil
	}
	entry, exists, err := l.exactSIDEntry(prefix)
	if err != nil {
		return false, err
	}
	if !exists || entry == nil {
		return false, nil
	}
	return uint32(entry.Action) == found.slot, nil
}

// DecapVRFsForSlot returns the deduplicated sorted VRF names whose local SID
// declarations currently reference endpoint slot.
func (m *Manager) DecapVRFsForSlot(slot uint32) []string {
	return m.localSIDs.DecapVRFsForSlot(slot)
}

// DecapVRFsForSlot returns the deduplicated sorted VRF names whose live local
// SIDs reference the given endpoint PROG_ARRAY slot.
func (l *LocalSIDSet) DecapVRFsForSlot(slot uint32) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	seen := make(map[string]struct{})
	var vrfs []string
	note := func(got AllocatedSID) {
		if got.slot == slot && got.decapVRF != "" {
			if _, dup := seen[got.decapVRF]; !dup {
				seen[got.decapVRF] = struct{}{}
				vrfs = append(vrfs, got.decapVRF)
			}
		}
	}
	for _, held := range l.live {
		for _, got := range held {
			note(got)
		}
	}
	// A draining SID still dispatches to its slot.
	for _, drains := range l.draining {
		for _, got := range drains {
			note(got)
		}
	}
	slices.Sort(vrfs)
	return vrfs
}

// SetEndpointSlotChecker installs fn to verify that the endpoint PROG_ARRAY
// slot a DecapVRF SID dispatches to currently holds a loaded XDP program.
// Set it once before the tracker is shared. A checker that can fail to read
// the slot should be installed with SetCheckedEndpointSlotChecker instead, so
// a failed read is not taken for an empty slot.
func (l *LocalSIDSet) SetEndpointSlotChecker(fn func(uint32) bool) {
	if fn == nil {
		l.SetCheckedEndpointSlotChecker(nil)
		return
	}
	l.SetCheckedEndpointSlotChecker(func(slot uint32) (bool, error) { return fn(slot), nil })
}

// SetCheckedEndpointSlotChecker is SetEndpointSlotChecker for a checker that
// reports a failed slot read as an error. DecapSIDChecked passes that error
// on rather than answering that the SID is not installed.
func (l *LocalSIDSet) SetCheckedEndpointSlotChecker(fn func(uint32) (bool, error)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.slotReady = fn
}

// SetChangeHook installs fn, called whenever this tracker changes what
// DecapSID answers: before it removes a SID's dispatch entry, so a route
// naming it can be withdrawn while it still forwards, and after it installs
// one. A dispatch entry deleted from the map by anything else is not
// reported; DecapSID re-reads the entry, so it stops answering with that SID
// at its next call. vrfName and behaviors scope which VRF /
// endpoint-behavior withdrawals must succeed for the hook to return nil; a
// non-nil error returned during pre-removal aborts removal of the dispatch
// entry so the SID stays live until withdrawal succeeds. fn runs on the
// reconciling goroutine with the tracker's operation lock held, so it must
// not declare or release SIDs; it may call DecapSID. Set it once, before the
// tracker is shared.
func (l *LocalSIDSet) SetChangeHook(fn func(vrfName string, behaviors []uint16) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onChange = fn
}

// changed runs the change hook for the given affected VRF / dropped behaviors.
// The caller must not hold l.mu.
func (l *LocalSIDSet) changed(vrfName string, behaviors []uint16) error {
	l.mu.Lock()
	fn := l.onChange
	l.mu.Unlock()
	if fn != nil {
		return fn(vrfName, behaviors)
	}
	return nil
}

// notifyingClaims tells the daemon when the holder of a behavior may have
// changed, which decides whose SID serves a VRF bound to it.
type notifyingClaims struct {
	BehaviorClaims
	changed func(vrfName string, behaviors []uint16) error
}

func droppedCodepoints(prev, next []uint16) []uint16 {
	var dropped []uint16
	for _, cp := range prev {
		if !slices.Contains(next, cp) {
			dropped = append(dropped, cp)
		}
	}
	return dropped
}

func (c notifyingClaims) Replace(plugin string, codepoints []uint16) error {
	prev := slices.Clone(c.BehaviorClaims.Claims(plugin))
	if err := c.BehaviorClaims.Replace(plugin, codepoints); err != nil {
		return err
	}
	dropped := droppedCodepoints(prev, codepoints)
	if len(dropped) == 0 {
		_ = c.changed("", nil)
		return nil
	}
	if err := c.changed("", dropped); err != nil {
		_ = c.BehaviorClaims.Replace(plugin, prev)
		_ = c.changed("", nil)
		return err
	}
	return nil
}

func (c notifyingClaims) Release(plugin string) {
	c.BehaviorClaims.Release(plugin)
	_ = c.changed("", nil)
}

// HolderOf keeps the wrapped registry's answer reachable through the
// wrapper (BehaviorHolders).
func (c notifyingClaims) HolderOf(codepoint uint16) (string, bool) {
	holders, ok := c.BehaviorClaims.(BehaviorHolders)
	if !ok {
		return "", false
	}
	return holders.HolderOf(codepoint)
}
