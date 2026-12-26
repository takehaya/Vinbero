package netresource

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// memberPort is a port resolved before a create or adopt changes anything.
// link is as it was then: its MasterIndex is the master a failed create or
// adopt gives the port back to.
type memberPort struct {
	name string // the name it was requested or recorded under
	link netlink.Link
	// runtime marks a recorded runtime member: one the kernel refuses does
	// not fail the call.
	runtime bool
}

// memberPlan is what a create or adopt does with the ports of its device.
type memberPlan struct {
	requested []string     // the names the request gives, for the record
	ports     []memberPort // the ports to enslave: the requested, then the recorded ones
	// lost are the recorded members that now have another master: they are
	// left there, and the device's record drops them.
	lost []string
}

// planMembers resolves the requested members. A name that does not resolve
// fails the call before any port is moved.
func planMembers(requested []string) (memberPlan, error) {
	p := memberPlan{requested: requested}
	for _, name := range requested {
		link, err := netlink.LinkByName(name)
		if err != nil {
			return memberPlan{}, fmt.Errorf("member interface %s not found: %w", name, err)
		}
		p.ports = append(p.ports, memberPort{name: name, link: link})
	}
	return p, nil
}

// planRecorded adds the members the device's record lists and the request
// does not name, so a device that was removed or emptied behind Vinbero's
// back gets its ports again instead of a record that lists ports it does not
// have. self is the ifindex of the existing device, 0 when there is none.
//
// Only a port without a master is taken. The request did not name these
// ports, so one that has another master by now is not moved: it is lost to
// this device. One that is not on the host stays in the record, and the next
// create or start enslaves it once it is back; a runtime member is lost, as
// at a start: its workload is gone. A runtime member never fails the call,
// here or in enslavePorts: the config attaches its bridges during the boot,
// which a workload's port must not block.
func (m *ResourceManager) planRecorded(p *memberPlan, device string, self int, recorded []string, runtime bool) error {
	for _, name := range recorded {
		if slices.Contains(p.requested, name) {
			continue
		}
		link, err := netlink.LinkByName(name)
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			m.logger.Warn("a recorded member is not on the host",
				zap.String("device", device), zap.String("member", name), zap.Bool("kept_in_record", !runtime))
			if runtime {
				p.lost = append(p.lost, name)
			}
			continue
		}
		if err != nil && runtime {
			m.warnRuntimeNotEnslaved(device, name, err)
			continue
		}
		if err != nil {
			return fmt.Errorf("recorded member %s lookup: %w", name, err)
		}
		if master := link.Attrs().MasterIndex; master != 0 && master != self {
			m.logger.Warn("a recorded member now has another master; leaving it there and dropping it from the record",
				zap.String("device", device), zap.String("member", name), zap.Int("master_ifindex", master))
			p.lost = append(p.lost, name)
			continue
		}
		p.ports = append(p.ports, memberPort{name: name, link: link, runtime: runtime})
	}
	return nil
}

func (m *ResourceManager) warnRuntimeNotEnslaved(device, member string, err error) {
	m.logger.Warn("runtime member not enslaved; keeping it in the record for the next attach or start",
		zap.String("device", device), zap.String("member", member), zap.Error(err))
}

// portNames are the interface names of the ports to enslave, whatever names
// they were given or recorded under.
func (p memberPlan) portNames() []string {
	out := make([]string, 0, len(p.ports))
	for _, port := range p.ports {
		out = append(out, port.link.Attrs().Name)
	}
	return out
}

// existingDevice looks up the device a create would make or adopt, and its
// ifindex (0: none). The kernel resolves an altname too, which the create
// path allows for a device renamed outside Vinbero (see adoptableDevice). A
// failed lookup is taken as an absent device: if it is there after all, the
// create fails on its name.
func existingDevice(name string) (netlink.Link, int) {
	link, err := linkByName(name)
	if err != nil {
		return nil, 0
	}
	return link, link.Attrs().Index
}

// adoptableDevice is existingDevice for a create: the link the name resolves
// to, by its own name or by an altname (the documented repair for a device
// renamed outside Vinbero, which keeps its Vinbero name as an altname). An
// altname that belongs to a device this package tracks under another name is
// not this device: adopting it would put that device in this record, and a
// later detach of this name would delete it.
func (m *ResourceManager) adoptableDevice(name string) (netlink.Link, int) {
	link, idx := existingDevice(name)
	if link == nil || link.Attrs().Name == name || !m.trackedUnderAnotherName(uint32(idx), link.Attrs().Name, name) {
		return link, idx
	}
	m.logger.Warn("a name resolves to an altname of another managed device; creating a device with this name instead of adopting that one",
		zap.String("name", name), zap.String("device", link.Attrs().Name), zap.Uint32("ifindex", uint32(idx)))
	return nil, 0
}

// trackedUnderAnotherName reports whether the link is the device of a VRF or
// bridge record that is not name: by its ifindex, or by the link's own name
// (a record whose saved ifindex is stale still names the device).
func (m *ResourceManager) trackedUnderAnotherName(ifindex uint32, own, name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	managed := func(recName string, recIfindex uint32) bool {
		if recName == name {
			return false
		}
		return (ifindex != 0 && recIfindex == ifindex) || recName == own
	}
	for _, v := range m.state.VRFs {
		if managed(v.Name, v.Ifindex) {
			return true
		}
	}
	for _, b := range m.state.Bridges {
		if managed(b.Name, b.Ifindex) {
			return true
		}
	}
	return false
}

// mergeMembers is the member list of a record after a create or adopt: what
// it was, without the lost members, and the requested ones.
func mergeMembers(recorded []string, plan memberPlan) []string {
	out := slices.DeleteFunc(recorded, func(n string) bool { return slices.Contains(plan.lost, n) })
	for _, member := range plan.requested {
		if !slices.Contains(out, member) {
			out = append(out, member)
		}
	}
	return out
}

// names are the names a record may list the port under.
func (p memberPort) names() []string {
	return append([]string{p.name}, linkNames(p.link)...)
}

// linkNames are the link's name and altnames.
func linkNames(link netlink.Link) []string {
	return append([]string{link.Attrs().Name}, link.Attrs().AltNames...)
}

// memberList is one list of member names in a record of the state.
type memberList struct {
	device  string // the bridge or VRF the record is of
	runtime bool   // the bridge's RuntimeMembers
	names   *[]string
}

// memberListsLocked returns every member list of the state, in the order
// Reconcile restores them. The caller holds m.mu and uses them under it.
func (m *ResourceManager) memberListsLocked() []memberList {
	var out []memberList
	for i := range m.state.Bridges {
		b := &m.state.Bridges[i]
		out = append(out, memberList{device: b.Name, names: &b.Members},
			memberList{device: b.Name, runtime: true, names: &b.RuntimeMembers})
	}
	for i := range m.state.VRFs {
		v := &m.state.VRFs[i]
		out = append(out, memberList{device: v.Name, names: &v.Members})
	}
	return out
}

// dropFromOthersLocked drops the ports device has now from the records of
// every other bridge and VRF. A port has one master, so a second record of
// it would move it back at the next start. The caller holds m.mu and stages
// the change together with device's own record.
func (m *ResourceManager) dropFromOthersLocked(device string, ports []memberPort) {
	lists := m.memberListsLocked()
	for _, p := range ports {
		names := p.names()
		for _, l := range lists {
			if l.device == device {
				continue
			}
			before := len(*l.names)
			*l.names = slices.DeleteFunc(*l.names, func(n string) bool { return slices.Contains(names, n) })
			if len(*l.names) != before {
				m.logger.Info("member port moved to another managed device",
					zap.String("member", p.name), zap.String("from", l.device), zap.String("to", device))
			}
		}
	}
}

// RecordedMembers returns the member ports each VRF device and each bridge
// records, by device name; a bridge's runtime members come last.
func (m *ResourceManager) RecordedMembers() (vrfs, bridges map[string][]string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vrfs = make(map[string][]string, len(m.state.VRFs))
	for _, v := range m.state.VRFs {
		vrfs[v.Name] = slices.Clone(v.Members)
	}
	bridges = make(map[string][]string, len(m.state.Bridges))
	for _, b := range m.state.Bridges {
		bridges[b.Name] = append(slices.Clone(b.Members), b.RuntimeMembers...)
	}
	return vrfs, bridges
}

// enslavePorts puts the ports of the plan into master, moving those that have
// another one (see enslave). On a failure every port has the master it had
// before the call; otherwise undo gives them back for a failure that comes
// later. A runtime member the kernel refuses leaves the plan's ports with a
// warning instead.
func (m *ResourceManager) enslavePorts(plan *memberPlan, master netlink.Link) (undo func(), err error) {
	var touched []memberPort
	undo = func() {
		for _, p := range touched {
			m.restoreMaster(p)
		}
	}
	ports := plan.ports
	plan.ports = make([]memberPort, 0, len(ports))
	for _, p := range ports {
		if p.link.Attrs().MasterIndex == master.Attrs().Index {
			plan.ports = append(plan.ports, p)
			continue
		}
		err := m.enslave(p.link, master, !p.runtime)
		if err != nil && p.runtime {
			m.warnRuntimeNotEnslaved(master.Attrs().Name, p.name, err)
			continue // it had no master to give it back to
		}
		// The kernel releases the port from its master before the new one
		// can refuse it, so the port that fails is given back too.
		touched = append(touched, p)
		if err != nil {
			undo()
			return func() {}, err
		}
		plan.ports = append(plan.ports, p)
	}
	return undo, nil
}

// restoreMaster gives a port back the master it had when it was resolved,
// with its configured IPv6 addresses (keepIPv6Addrs). A failure is logged:
// the caller already returns the error that led here.
func (m *ResourceManager) restoreMaster(p memberPort) {
	err := m.keepIPv6Addrs(p.link, func() error {
		if prev := p.link.Attrs().MasterIndex; prev != 0 {
			return netlink.LinkSetMasterByIndex(p.link, prev)
		}
		return netlink.LinkSetNoMaster(p.link)
	})
	if err != nil {
		m.logger.Warn("cannot give a member port back to the master it had before a failed create",
			zap.String("member", p.name), zap.Int("master_ifindex", p.link.Attrs().MasterIndex), zap.Error(err))
	}
}

// removeFailedDevice deletes the device a failed create made. made is the
// object LinkAdd was given, which holds the new device's ifindex: the name
// may be another device's by now.
func (m *ResourceManager) removeFailedDevice(made netlink.Link) {
	if err := netlink.LinkDel(made); err != nil {
		m.logger.Warn("cannot remove the device of a failed create",
			zap.String("name", made.Attrs().Name), zap.Error(err))
	}
}
