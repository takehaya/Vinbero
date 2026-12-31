package netresource

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// checkVrfTable refuses the routing tables the kernel's own ip rules look up
// for the whole host: local (255), main (254) and default (253). As a VRF's
// table, main would carry the VRF's traffic on the host's routes, and the
// unreachable default in local, which is looked up first, would end every
// lookup for a destination that is not the host's own address.
func checkVrfTable(tableID uint32) error {
	switch tableID {
	case unix.RT_TABLE_DEFAULT, unix.RT_TABLE_MAIN, unix.RT_TABLE_LOCAL:
		return fmt.Errorf("table %d is reserved by the kernel (253 default, 254 main, 255 local) and cannot be a VRF's table", tableID)
	}
	return nil
}

// refuseTemplateName refuses a device name with a '%' that a create is about
// to make: the kernel reads it as a format template ("%d" becomes a number),
// so the device would be made under another name and the lookup by the name
// asked for would fail. Only a create is checked, after the lookup that
// adopts an existing device (which may carry the name as an altname) and
// never for a stored record, so a name that exists keeps working.
func refuseTemplateName(kind, name string) error {
	if !strings.ContainsRune(name, '%') {
		return nil
	}
	return fmt.Errorf("%s %s: the kernel reads a '%%' in a new device name as a format template (a number replaces it), so the device would not have that name; use a name without '%%'", kind, name)
}

// refuseRecordedTemplateName refuses to make the device of a recorded name
// with a '%': only a record adopted under such an altname has one, and
// LinkAdd would make a device under another name. device says which device
// can take the name again; remove is the command that deletes the record.
// The IRBs that use the device go first: their records name it, so a
// delete is refused while they exist, and a start without an L3 VRF stops
// on them.
func refuseRecordedTemplateName(kind, name, device, remove string) error {
	if !strings.ContainsRune(name, '%') {
		return nil
	}
	return fmt.Errorf("%s %s is gone, and a new device cannot take the name: the kernel reads its '%%' as a format template. Give %s the name %s as an altname again. To drop the %s instead, take it out of the config and delete its record together with the IRBs that use it: `vinbero vrf irb-detach` for each, then `%s`; while vinberod cannot start, delete its record and each IRB record that names it from the state file", kind, name, device, name, kind, remove)
}

// CreateVrf creates (or idempotently adopts) the kernel VRF device and
// persists it. On a persist failure the kernel device and the in-memory
// record are NOT rolled back: the error is returned with the device's
// ifindex so the caller sees the divergence and still knows the device is
// there, a retry re-adopts and converges, and the next successful persist
// writes the whole state anyway.
//
// A tracked VRF gets the members its record lists along with the requested
// ones (planRecorded), also when its device is gone and this call makes a new
// one. Another table than the recorded one is refused.
//
// Unless noUnreachableDefault is set, the VRF's table gets an unreachable
// default for IPv4 and IPv6 (see ensureUnreachableDefault), on a fresh create
// and on an adopt alike. The setting of a tracked VRF is not changed here: a
// request that asks for the other one is refused (see
// checkUnreachableDefault).
//
// l3mdevRule is the VRF's enable_l3mdev_rule: nil when it is not given, which
// leaves the rule to KeepL3mdevRule; true adds the rule now if it is missing;
// false records the opt-out.
//
// A table the kernel reserves is refused before anything is touched
// (checkVrfTable).
func (m *ResourceManager) CreateVrf(name string, tableID uint32, members []string, l3mdevRule *bool, noUnreachableDefault bool) (uint32, error) {
	enableL3mdevRule := l3mdevRule != nil && *l3mdevRule
	if err := checkVrfTable(tableID); err != nil {
		return 0, fmt.Errorf("VRF %s: %w", name, err)
	}
	// Reconcile ignores a config opt-out on a different table. Report
	// the table mismatch first so the repair still works if both changed.
	tracked, recorded := m.GetVrfByName(name)
	if recorded && tracked.TableID != tableID {
		return 0, fmt.Errorf("VRF %s is tracked with table %d, requested %d. "+
			"To change tables, start with table %d in the config, remove all references to %s, "+
			"run vinbero vrf delete --name %s, then change the config to table %d and restart",
			name, tracked.TableID, tableID, tracked.TableID, name, name, tableID)
	}
	if err := m.checkUnreachableDefault(name, noUnreachableDefault); err != nil {
		return 0, err
	}
	plan, err := planMembers(members)
	if err != nil {
		return 0, err
	}
	existing, self := existingDevice(name)
	if recorded {
		if err := m.planRecorded(&plan, memberList{device: name, vrf: name, names: &tracked.Members}, self); err != nil {
			return 0, fmt.Errorf("VRF %s: %w", name, err)
		}
	}
	if existing == nil && !recorded {
		if err := refuseTemplateName("VRF", name); err != nil {
			return 0, err
		}
	}

	// The table check looks at the ports the VRF is to have, so without those
	// it lost.
	records := m.ListVrfs()
	for i := range records {
		if records[i].Name == name {
			records[i].Members = mergeMembers(records[i].Members, plan)
		}
	}
	// Saved before a route goes in, so a crash before the record is saved
	// does not leave the route to the operator (PendingUnreachable). stale
	// is what an earlier run left pending for the VRF and the start could
	// not remove: those routes are Vinbero's too.
	stale, marked := m.markPending(name, tableID, noUnreachableDefault)
	var ifindex uint32
	var added []string
	done := "adopting"
	if existing != nil {
		ifindex, added, err = m.adoptVrfDevice(records, existing, name, tableID, &plan, enableL3mdevRule, noUnreachableDefault)
	} else {
		done = "creating"
		ifindex, added, err = m.createVrfNetlink(records, name, tableID, &plan, enableL3mdevRule, noUnreachableDefault)
	}
	if err != nil {
		// added holds the routes the failed call could not remove again;
		// they may be there with nothing marked, when the table had the
		// route at the check and lost it before the add.
		if marked || len(added) > 0 {
			if uerr := m.settlePending(name, tableID, mergeFamilies(stale, added)); uerr != nil {
				err = errors.Join(err, fmt.Errorf("persist state after the failed create of VRF %s: %w", name, uerr))
			}
		}
		return 0, err
	}
	// An opted-out record would keep stale routes: they stay pending, and the
	// next start gives them up by the opt-out's rule.
	claim, keep := mergeFamilies(added, stale), []string(nil)
	if noUnreachableDefault {
		claim, keep = added, stale
	}
	g := m.ensureVrfInState(name, tableID, plan, l3mdevRule, noUnreachableDefault, claim, keep, ifindex)
	if err := m.waitDurable(g); err != nil {
		return ifindex, fmt.Errorf("persist state after %s VRF %s: %w", done, name, err)
	}
	if existing == nil {
		m.logger.Info("Created VRF",
			zap.String("name", name), zap.Uint32("table_id", tableID), zap.Uint32("ifindex", ifindex))
	}
	m.warnSharedOptOut(name)
	return ifindex, nil
}

// adoptVrfDevice takes over an existing link as the managed VRF device. The
// link is adopted only when it really is a VRF on the requested table -- a
// bare name match must not adopt, or a typo like --name eth1 would put the
// NIC into the state file and a later delete would LinkDel it. The adopted
// device is converged on the request: brought up (an operator-created
// admin-DOWN device would blackhole End.DT* decap behind a successful
// create), missing members enslaved (LinkSetMaster is idempotent) and the
// l3mdev rule added when asked, so an adopt is not silently weaker than a
// fresh create. The table gets its unreachable default before any member is
// enslaved, so no member's traffic falls through to main in between; a
// failure after that gives the members it moved back to the master they had
// and removes the routes this call added. It returns the families whose
// route this call added, and on a failure those whose removal failed.
// Reconcile adopts state entries through the same path. records are the
// tracked VRFs (checkTable).
func (m *ResourceManager) adoptVrfDevice(records []ManagedVrf, link netlink.Link, name string, tableID uint32, plan *memberPlan, enableL3mdevRule, noUnreachableDefault bool) (uint32, []string, error) {
	vrfLink, ok := link.(*netlink.Vrf)
	if !ok {
		return 0, nil, fmt.Errorf("link %s exists but is %s, not a VRF device", name, link.Type())
	}
	if vrfLink.Table != tableID {
		return 0, nil, fmt.Errorf("VRF %s exists with table %d, requested %d (delete it first to change tables)", name, vrfLink.Table, tableID)
	}
	mayClose, err := m.checkTable(records, name, tableID, plan.portNames(), noUnreachableDefault)
	if err != nil {
		return 0, nil, fmt.Errorf("VRF %s: %w", name, err)
	}
	var added []string
	if !noUnreachableDefault && mayClose {
		if added, err = m.ensureUnreachableDefault(tableID); err != nil {
			return 0, added, fmt.Errorf("VRF %s: %w", name, err)
		}
	}
	giveBack := func() {}
	fail := func(err error) (uint32, []string, error) {
		// Before the routes go, so no member's traffic falls through to main.
		giveBack()
		return 0, m.removeFamiliesLeft(tableID, added), err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fail(fmt.Errorf("set VRF %s up: %w", name, err))
	}
	if giveBack, err = m.enslavePorts(plan, link); err != nil {
		return fail(err)
	}
	if enableL3mdevRule {
		if err := m.ensureL3mdevRule("enable_l3mdev_rule is set for VRF " + name); err != nil {
			return fail(fmt.Errorf("add l3mdev rule: %w", err))
		}
	}
	return uint32(link.Attrs().Index), added, nil
}

// recordedPortsOf returns the recorded members of the VRF name that are
// ports of its device link: one lookup per member of this VRF.
func (m *ResourceManager) recordedPortsOf(name string, link netlink.Link) []netlink.Link {
	m.mu.RLock()
	idx := slices.IndexFunc(m.state.VRFs, func(v ManagedVrf) bool { return v.Name == name })
	var members []string
	if idx >= 0 {
		members = slices.Clone(m.state.VRFs[idx].Members)
	}
	m.mu.RUnlock()
	var ports []netlink.Link
	for _, member := range members {
		if port, err := netlink.LinkByName(member); err == nil && port.Attrs().MasterIndex == link.Attrs().Index {
			ports = append(ports, port)
		}
	}
	return ports
}

// DeleteVrf deletes the kernel VRF device and its record. It refuses while
// an IRB record names the VRF as its L3 VRF (refuseIRBUser).
func (m *ResourceManager) DeleteVrf(name string) error {
	if err := m.refuseIRBUser(name); err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	switch {
	case err == nil:
		// Mirror the adopt path's type check: if the managed VRF vanished
		// out-of-band and an unrelated link now bears the name, LinkDel would
		// destroy that interface. Treat it like an absent device instead —
		// the managed VRF is gone either way, so only the state entry goes.
		if _, ok := link.(*netlink.Vrf); !ok {
			m.logger.Warn("link with this name is not a VRF device; removing state entry only",
				zap.String("name", name), zap.String("type", link.Type()))
			break
		}
		if tracked, ok := m.GetVrfByName(name); ok && len(tracked.UnreachableDefaultAdded) > 0 {
			// Check that we can list devices before touching the VRF.
			// Release must list them again: another VRF may join the
			// table while we save and restore port addresses.
			if _, err := listVrfDevices(); err != nil {
				return fmt.Errorf("list VRF devices before deleting VRF %s: %w", name, err)
			}
		}
		// The kernel releases the ports with the device, which takes
		// their IPv6 addresses off as an enslave does (keepIPv6Addrs).
		if err := m.keepIPv6AddrsOf(m.recordedPortsOf(name, link), func() error { return netlink.LinkDel(link) }); err != nil {
			return fmt.Errorf("delete VRF %s: %w", name, err)
		}
	case errors.As(err, &netlink.LinkNotFoundError{}):
		// The device is already gone (e.g. removed with raw `ip link del`).
		// Fall through to drop the state entry, so a vanished device does not
		// leave an undeletable record behind — delete is idempotent.
		m.logger.Warn("VRF device already absent; removing state entry only", zap.String("name", name))
	default:
		return fmt.Errorf("VRF %s lookup: %w", name, err)
	}

	// The unreachable default stays in the table after the device is gone,
	// so the routes this VRF added are released here, before the state entry
	// that records them goes: a failed removal is retried by the next delete.
	m.mu.Lock()
	idx := slices.IndexFunc(m.state.VRFs, func(v ManagedVrf) bool { return v.Name == name })
	if idx >= 0 {
		if err := m.releaseUnreachableLocked(idx); err != nil {
			m.mu.Unlock()
			return fmt.Errorf("VRF %s: %w", name, err)
		}
	}
	filtered := m.state.VRFs[:0]
	for _, v := range m.state.VRFs {
		if v.Name != name {
			filtered = append(filtered, v)
		}
	}
	m.state.VRFs = filtered
	m.deviceDeletedLocked(name)
	g := m.stageLocked()
	m.mu.Unlock()

	if err := m.waitDurable(g); err != nil {
		// The kernel device is gone and the record is removed in memory; the
		// next successful persist flushes it from disk too. Surface the error
		// so the operator knows disk state is momentarily behind.
		return fmt.Errorf("persist state after deleting VRF %s: %w", name, err)
	}

	m.logger.Info("Deleted VRF", zap.String("name", name))
	return nil
}

func (m *ResourceManager) ListVrfs() []ManagedVrf {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]ManagedVrf, len(m.state.VRFs))
	copy(result, m.state.VRFs)
	for i := range result {
		// Deep-copy the slices: the shallow struct copy would alias the
		// state-owned backing arrays, which ensureVrfInState appends to.
		result[i].Members = slices.Clone(result[i].Members)
		result[i].UnreachableDefaultAdded = slices.Clone(result[i].UnreachableDefaultAdded)
	}
	return result
}

// ensureVrfInState upserts the record. For a tracked name the request is
// MERGED into the existing entry rather than replacing it: the runtime only
// ever converges a device upward (enslave missing members, add the l3mdev
// rule — never unenslave or remove), so the state must record the union or an
// adopt with unspecified members/l3mdev (the CLI defaults) would silently
// weaken what Reconcile recreates after a reboot. Shrinking a device is a
// delete + recreate, same as changing its table; only the members that belong
// elsewhere now leave the record (planRecorded). The unreachable-default
// setting is recorded as given (CreateVrf refuses one that differs from a
// tracked VRF's), and added joins the families whose route Vinbero added,
// in the same change that drops what the call had pending, but for
// stillPending. The
// ports leave the records of the other devices in the same change
// (dropFromOthersLocked).
func (m *ResourceManager) ensureVrfInState(name string, tableID uint32, plan memberPlan, l3mdevRule *bool, noUnreachableDefault bool, added, stillPending []string, ifindex uint32) (staged uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() { staged = m.stageLocked() }()
	m.dropFromOthersLocked(name, plan.ports)
	m.leavePlannedLocked(plan)
	m.dropPendingLocked(name, tableID) // added says what the call put in
	m.markPendingLocked(name, tableID, stillPending)
	for i := range m.state.VRFs {
		if m.state.VRFs[i].Name != name {
			continue
		}
		e := &m.state.VRFs[i]
		e.TableID = tableID // verified against the live device or the record by the caller
		e.Ifindex = ifindex
		if l3mdevRule != nil {
			e.EnableL3mdevRule, e.L3mdevRuleOptOut = *l3mdevRule, !*l3mdevRule
		}
		e.setNoUnreachableDefault(noUnreachableDefault)
		e.addUnreachableFamilies(added)
		e.Members = mergeMembers(e.Members, plan)
		m.openHeldTablesLocked()
		return
	}
	v := ManagedVrf{
		Name: name, TableID: tableID, Members: slices.Clone(plan.requested),
		EnableL3mdevRule: l3mdevRule != nil && *l3mdevRule,
		L3mdevRuleOptOut: l3mdevRule != nil && !*l3mdevRule,
		Ifindex:          ifindex,
	}
	v.setNoUnreachableDefault(noUnreachableDefault)
	v.addUnreachableFamilies(added)
	m.state.VRFs = append(m.state.VRFs, v)
	m.openHeldTablesLocked()
	return
}

// vrfLinkAdd is replaced in tests that need a kernel without the vrf module.
var vrfLinkAdd = netlink.LinkAdd

// vrfAddError names the likely cause when the kernel does not know the link
// type: Ubuntu cloud images, for example, have no vrf module.
func vrfAddError(name string, err error) error {
	if errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("create VRF %s: %w (is the vrf kernel module available? on Ubuntu, linux-modules-extra-$(uname -r) has it)", name, err)
	}
	return fmt.Errorf("create VRF %s: %w", name, err)
}

// createVrfNetlink creates a VRF and enslaves members via netlink. Like the
// adopt, it adds the unreachable default before enslaving any member. A
// failure after the device exists gives the members back to the master they
// had and removes the routes this call added and the device itself, so a
// failed create leaves nothing behind. It returns the families whose route
// it added, and on a failure those whose removal failed. records are the
// tracked VRFs (checkTable, which runs before the device is made).
func (m *ResourceManager) createVrfNetlink(records []ManagedVrf, name string, tableID uint32, plan *memberPlan, enableL3mdevRule, noUnreachableDefault bool) (uint32, []string, error) {
	if err := refuseRecordedTemplateName("VRF", name, fmt.Sprintf("a VRF device with table %d", tableID), "vinbero vrf delete"); err != nil {
		return 0, nil, err
	}
	mayClose, err := m.checkTable(records, name, tableID, plan.portNames(), noUnreachableDefault)
	if err != nil {
		return 0, nil, fmt.Errorf("VRF %s: %w", name, err)
	}
	vrf := &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		Table:     tableID,
	}
	if err := vrfLinkAdd(vrf); err != nil {
		return 0, nil, vrfAddError(name, err)
	}

	var added []string
	giveBack := func() {}
	fail := func(err error) (uint32, []string, error) {
		// Before the routes go, so no member's traffic falls through to main.
		giveBack()
		left := m.removeFamiliesLeft(tableID, added)
		m.removeFailedDevice(vrf)
		return 0, left, err
	}

	link, err := netlink.LinkByName(name)
	if err != nil {
		return fail(fmt.Errorf("find created VRF %s: %w", name, err))
	}

	if !noUnreachableDefault && mayClose {
		if added, err = m.ensureUnreachableDefault(tableID); err != nil {
			return fail(fmt.Errorf("VRF %s: %w", name, err))
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fail(fmt.Errorf("set VRF %s up: %w", name, err))
	}

	if giveBack, err = m.enslavePorts(plan, link); err != nil {
		return fail(err)
	}

	if enableL3mdevRule {
		if err := m.ensureL3mdevRule("enable_l3mdev_rule is set for VRF " + name); err != nil {
			return fail(fmt.Errorf("add l3mdev rule: %w", err))
		}
	}

	return uint32(link.Attrs().Index), added, nil
}
