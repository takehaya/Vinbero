package netresource

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// CreateBridge creates (or idempotently adopts) the kernel bridge and
// persists it. A tracked bridge gets the members its record lists along with
// the requested ones (planRecorded), also when its device is gone and this
// call makes a new one. On a persist failure the kernel device and the
// in-memory record are NOT rolled back: the error is returned so the caller
// sees the divergence, a retry re-adopts and converges, and the next
// successful persist writes the whole state anyway.
//
// A create or adopt that fails before that gives every member it moved back
// to the master it had, and removes the bridge it made.
func (m *ResourceManager) CreateBridge(name string, bdID uint16, members []string, ownerVRF string) (uint32, error) {
	plan, err := planMembers(members)
	if err != nil {
		return 0, err
	}
	existing, self := existingDevice(name)
	// bd_id and the owning VRF are not kernel attributes, so identity is
	// verified against the state entry: a tracked bridge cannot silently
	// change bd_id (the data-plane FDB scope) or move to another VRF. That
	// holds for one whose device is gone too, since its members come along.
	tracked, known := m.GetBridgeByName(name)
	if known {
		if tracked.BdID != bdID {
			return 0, fmt.Errorf("bridge %s is tracked with bd_id %d, requested %d (detach it first to change bd_id)", name, tracked.BdID, bdID)
		}
		if tracked.VRF != "" && ownerVRF != "" && tracked.VRF != ownerVRF {
			return 0, fmt.Errorf("bridge %s is owned by vrf %q, requested %q", name, tracked.VRF, ownerVRF)
		}
		if err := m.planRecorded(&plan, name, self, tracked.Members, false); err != nil {
			return 0, fmt.Errorf("bridge %s: %w", name, err)
		}
		if err := m.planRecorded(&plan, name, self, tracked.RuntimeMembers, true); err != nil {
			return 0, fmt.Errorf("bridge %s: %w", name, err)
		}
	}

	var ifindex uint32
	done := "adopting"
	if existing != nil {
		ifindex, err = m.adoptBridgeDevice(existing, name, &plan)
	} else {
		done = "creating"
		ifindex, err = m.createBridgeNetlink(name, &plan)
	}
	if err != nil {
		return 0, err
	}
	g := m.ensureBridgeInState(name, bdID, plan, ifindex, ownerVRF)
	if err := m.waitDurable(g); err != nil {
		return 0, fmt.Errorf("persist state after %s bridge %s: %w", done, name, err)
	}
	if existing == nil {
		m.logger.Info("Created bridge",
			zap.String("name", name), zap.Uint16("bd_id", bdID), zap.Uint32("ifindex", ifindex),
			zap.String("vrf", ownerVRF))
	}
	return ifindex, nil
}

// adoptBridgeDevice takes over an existing link as the managed bridge. The
// link is adopted only when it really is a bridge device -- a bare name
// match must not adopt, or a typo like --name eth1 would put the NIC into
// the state file and a later detach would LinkDel it. The adopted device is
// converged on the request: brought up (an operator-created admin-DOWN
// bridge would blackhole End.DT2 decap behind a successful attach) and
// missing members enslaved (LinkSetMaster is idempotent), so an adopt is
// not silently weaker than a fresh create. Reconcile adopts state entries
// through the same path; identity (bd_id / owner VRF) is checked by the
// caller against the tracked entry, since it is not a kernel attribute.
func (m *ResourceManager) adoptBridgeDevice(link netlink.Link, name string, plan *memberPlan) (uint32, error) {
	if _, ok := link.(*netlink.Bridge); !ok {
		return 0, fmt.Errorf("link %s exists but is %s, not a bridge device", name, link.Type())
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return 0, fmt.Errorf("set bridge %s up: %w", name, err)
	}
	if _, err := m.enslavePorts(plan, link); err != nil {
		return 0, err
	}
	return uint32(link.Attrs().Index), nil
}

// DeleteBridge deletes the kernel bridge and its record. It refuses while an
// IRB record names the bridge (refuseIRBUser).
func (m *ResourceManager) DeleteBridge(name string) error {
	if err := m.refuseIRBUser(name); err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	switch {
	case err == nil:
		// Mirror the adopt path's type check: if the managed bridge vanished
		// out-of-band and an unrelated link now bears the name, LinkDel would
		// destroy that interface. Treat it like an absent device instead —
		// the managed bridge is gone either way, so only the state entry goes.
		if _, ok := link.(*netlink.Bridge); !ok {
			m.logger.Warn("link with this name is not a bridge device; removing state entry only",
				zap.String("name", name), zap.String("type", link.Type()))
			break
		}
		if err := netlink.LinkDel(link); err != nil {
			return fmt.Errorf("delete bridge %s: %w", name, err)
		}
	case errors.As(err, &netlink.LinkNotFoundError{}):
		// The device is already gone (e.g. removed with raw `ip link del`).
		// Fall through to drop the state entry, so a vanished device does not
		// leave an undeletable record behind — delete is idempotent.
		m.logger.Warn("bridge device already absent; removing state entry only", zap.String("name", name))
	default:
		return fmt.Errorf("bridge %s lookup: %w", name, err)
	}

	m.mu.Lock()
	filtered := m.state.Bridges[:0]
	for _, b := range m.state.Bridges {
		if b.Name != name {
			filtered = append(filtered, b)
		}
	}
	m.state.Bridges = filtered
	g := m.stageLocked()
	m.mu.Unlock()

	if err := m.waitDurable(g); err != nil {
		// The kernel device is gone and the record is removed in memory; the
		// next successful persist flushes it from disk too. Surface the error
		// so the operator knows disk state is momentarily behind.
		return fmt.Errorf("persist state after deleting bridge %s: %w", name, err)
	}

	m.logger.Info("Deleted bridge", zap.String("name", name))
	return nil
}

func (m *ResourceManager) ListBridges() []ManagedBridge {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]ManagedBridge, len(m.state.Bridges))
	copy(result, m.state.Bridges)
	for i := range result {
		// Deep-copy Members: the shallow struct copy would alias the
		// state-owned backing array, which ensureBridgeInState appends to.
		result[i].Members = slices.Clone(result[i].Members)
		result[i].RuntimeMembers = slices.Clone(result[i].RuntimeMembers)
	}
	return result
}

// ensureBridgeInState upserts the record. For a tracked name the request is
// MERGED into the existing entry (member union, owner filled when empty): the
// runtime only ever converges a bridge upward (enslave missing members, never
// unenslave), so the state must record the union or an adopt with unspecified
// members would silently weaken what Reconcile recreates after a reboot. Only
// the members lost to another master leave it (planRecorded). Shrinking a
// bridge is a detach + re-attach. The caller has already verified bd_id /
// owner identity against the tracked entry. The ports leave the records of
// the other devices in the same change (dropFromOthersLocked).
func (m *ResourceManager) ensureBridgeInState(name string, bdID uint16, plan memberPlan, ifindex uint32, ownerVRF string) (staged uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() { staged = m.stageLocked() }()
	m.dropFromOthersLocked(name, plan.ports)
	for i := range m.state.Bridges {
		if m.state.Bridges[i].Name != name {
			continue
		}
		e := &m.state.Bridges[i]
		e.BdID = bdID // verified against the tracked entry by the adopt check
		e.Ifindex = ifindex
		if e.VRF == "" {
			e.VRF = ownerVRF
		}
		e.Members = mergeMembers(e.Members, plan)
		// A runtime member now declared at attach time is a plain member.
		e.RuntimeMembers = slices.DeleteFunc(e.RuntimeMembers, func(r string) bool {
			return slices.Contains(e.Members, r) || slices.Contains(plan.lost, r)
		})
		return
	}
	m.state.Bridges = append(m.state.Bridges, ManagedBridge{
		Name: name, BdID: bdID, Members: slices.Clone(plan.requested),
		Ifindex: ifindex, VRF: ownerVRF,
	})
	return
}

// createBridgeNetlink creates a bridge and enslaves members via netlink. A
// failure after the device exists gives the members back and removes the
// device, so a failed create leaves nothing behind. Does not touch
// ResourceManager state — caller is responsible for that.
func (m *ResourceManager) createBridgeNetlink(name string, plan *memberPlan) (uint32, error) {
	bridge := &netlink.Bridge{
		LinkAttrs: netlink.LinkAttrs{Name: name},
	}
	if err := netlink.LinkAdd(bridge); err != nil {
		return 0, fmt.Errorf("create bridge %s: %w", name, err)
	}
	fail := func(err error) (uint32, error) {
		m.removeFailedDevice(bridge)
		return 0, err
	}

	link, err := netlink.LinkByName(name)
	if err != nil {
		return fail(fmt.Errorf("find created bridge %s: %w", name, err))
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fail(fmt.Errorf("set bridge %s up: %w", name, err))
	}
	if _, err := m.enslavePorts(plan, link); err != nil {
		return fail(err)
	}
	return uint32(link.Attrs().Index), nil
}
