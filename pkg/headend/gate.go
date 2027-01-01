package headend

import (
	"errors"
	"fmt"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
	"strings"
)

const MUPGateOwner bpf.OwnerTag = "builtin:v1:mup-gate"

// gateID names one gate's references: a gate is an entry of one VRF, the
// VRF of the uplinks it fronts, so the same endpoint in two VRFs is two
// gates.
func gateID(af Family, vrfID uint32, prefix string) string {
	return fmt.Sprintf("%d/%d/%s", af, vrfID, prefix)
}

// KeepGateReferences protects a recovered uplink before repairing its gate.
// Unlike a new session's SetGateReferences, an error retains the reference:
// persistent forwarding already exists and must not lose its dependency when
// startup prunes unreferenced gates. Release with SetGateReferences(..., 0).
func (r *Reconciler) KeepGateReferences(af Family, vrfID uint32, prefix string, mode uint8, owner bpf.OwnerTag, refs int) error {
	if (af != AFv4 && af != AFv6) || refs <= 0 || owner == "" {
		return fmt.Errorf("invalid recovered gate reference")
	}
	if (af == AFv4 && mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)) || (af == AFv6 && mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID)) {
		return fmt.Errorf("invalid MUP gate mode")
	}
	key, err := canonicalPrefix(af, prefix)
	if err != nil {
		return err
	}
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	if r.gateRefs == nil {
		r.gateRefs = map[string]map[bpf.OwnerTag]int{}
	}
	id := gateID(af, vrfID, key)
	if r.gateRefs[id] == nil {
		r.gateRefs[id] = map[bpf.OwnerTag]int{}
	}
	r.gateRefs[id][owner] = refs
	return r.writeGate(af, ID{VRF: vrfID, Prefix: key}, mode)
}

// writeGate puts the shared gate entry, taking over one the built-in MUP
// applier wrote under its own owner before gates were shared.
func (r *Reconciler) writeGate(af Family, key ID, mode uint8) error {
	current, found, err := getOwner(r.maps, af, key)
	if err != nil {
		return err
	}
	if found && isLegacyMUPGateOwner(current) {
		if err := r.remove(af, key, current); err != nil {
			return err
		}
	}
	return r.put(af, key, &bpf.HeadendEntry{Mode: mode}, MUPGateOwner)
}

// isLegacyMUPGateOwner reports a gate the built-in MUP applier wrote under
// its own owner before gates were shared.
func isLegacyMUPGateOwner(o bpf.OwnerTag) bool {
	return o != MUPGateOwner && strings.HasPrefix(string(o), "bgp:") && strings.HasSuffix(string(o), ":mup-gate")
}

// SetGateReferences shares a physical endpoint gate of one VRF across
// service owners. Drop the final reference only after the corresponding
// uplink delete succeeds.
func (r *Reconciler) SetGateReferences(af Family, vrfID uint32, prefix string, mode uint8, owner bpf.OwnerTag, refs int) error {
	if (af == AFv4 && mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)) || (af == AFv6 && mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID)) {
		return fmt.Errorf("invalid MUP gate mode")
	}
	if refs < 0 || owner == "" {
		return fmt.Errorf("invalid gate references")
	}
	key, err := canonicalPrefix(af, prefix)
	if err != nil {
		return err
	}
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	id := gateID(af, vrfID, key)
	if r.gateRefs == nil {
		r.gateRefs = map[string]map[bpf.OwnerTag]int{}
	}
	held := r.gateRefs[id]
	if held == nil {
		held = map[bpf.OwnerTag]int{}
	}
	total := refs
	for other, n := range held {
		if other != owner {
			total += n
		}
	}
	if total > 0 {
		// A release while others still hold the gate rewrites it; on a prefix
		// another owner holds that write is refused, and the lower count still
		// stands (as removeGate drops the last one).
		err := r.writeGate(af, ID{VRF: vrfID, Prefix: key}, mode)
		if err != nil && (!errors.Is(err, bpf.ErrEntryOwnerMismatch) || refs >= held[owner]) {
			return err
		}
	} else if err := r.removeGate(af, ID{VRF: vrfID, Prefix: key}); err != nil {
		return err
	}
	if refs == 0 {
		delete(held, owner)
	} else {
		held[owner] = refs
	}
	if len(held) == 0 {
		delete(r.gateRefs, id)
	} else {
		r.gateRefs[id] = held
	}
	return nil
}

// removeGate deletes the shared gate entry once nobody references it, also
// one still under the built-in applier's own owner from before gates were
// shared. An entry another owner holds is no gate of ours: a reference kept
// for it (KeepGateReferences records one even when the write is refused) has
// nothing to remove, and deleting it again could never succeed.
func (r *Reconciler) removeGate(af Family, key ID) error {
	owner := MUPGateOwner
	if current, found, err := getOwner(r.maps, af, key); err != nil {
		return err
	} else if found && isLegacyMUPGateOwner(current) {
		owner = current
	}
	if err := r.remove(af, key, owner); err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		return err
	}
	return nil
}

// PruneUnreferencedMUPGates runs after persistent uplink inventories have seeded
// their references. gateMu also protects gates held by a live built-in apply.
// It walks the owner records, not the entries: a record whose entry is gone
// (a stop between the two deletes, with pinned maps) would otherwise stay
// and refuse every other owner's headend on that prefix.
func (r *Reconciler) PruneUnreferencedMUPGates() error {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	for _, af := range []Family{AFv4, AFv6} {
		owned, err := ownedIDs(r.maps, MUPGateOwner, af)
		if err != nil {
			return err
		}
		keys := make([]ID, 0, len(owned))
		for key := range owned {
			keys = append(keys, key)
		}
		sortIDs(keys)
		for _, key := range keys {
			if len(r.gateRefs[gateID(af, key.VRF, key.Prefix)]) == 0 {
				if err = r.remove(af, key, MUPGateOwner); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// CheckReplacement checks a composition's headend or shared gate before
// withdrawing dependent routes. The write checks ownership again. A gate
// released by this same owner may become a regular headend only when no
// other owner still references it.
func (r *Reconciler) CheckReplacement(owner bpf.OwnerTag, af Family, key ID, gate, release bool) error {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	holder, found, err := ownerForWrite(r.maps, af, key, owner)
	if err != nil {
		return err
	}
	allowed := !found || holder == owner || gate && (holder == MUPGateOwner || isLegacyMUPGateOwner(holder))
	if release && holder == MUPGateOwner {
		refs := r.gateRefs[gateID(af, key.VRF, key.Prefix)]
		allowed = allowed || len(refs) == 1 && refs[owner] > 0
	}
	if r.leases != nil {
		if h, ok := r.leases.HolderOf(af.leaseKind(), leaseKey(key)); ok && h != owner && (h != MUPGateOwner || !allowed) {
			return &ownership.LeaseError{Kind: af.leaseKind(), Key: leaseKey(key), Holder: h}
		}
	}
	if allowed {
		return nil
	}
	return ownerConflict(af, key, holder, owner)
}
