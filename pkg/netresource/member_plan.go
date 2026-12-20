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
// create or start enslaves it once it is back.
func (m *ResourceManager) planRecorded(p *memberPlan, device string, self int, recorded []string) error {
	for _, name := range recorded {
		if slices.Contains(p.requested, name) {
			continue
		}
		link, err := netlink.LinkByName(name)
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			m.logger.Warn("a recorded member is not on the host; it stays recorded",
				zap.String("device", device), zap.String("member", name))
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
		p.ports = append(p.ports, memberPort{name: name, link: link})
	}
	return nil
}

// existingDevice looks up the device a create would make or adopt, and its
// ifindex (0: none). A failed lookup is taken as an absent device: if it is
// there after all, the create fails on its name.
func existingDevice(name string) (netlink.Link, int) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, 0
	}
	return link, link.Attrs().Index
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

// enslavePorts puts the ports into master, moving those that have another
// one (see enslave). On a failure every port has the master it had before
// the call; otherwise undo gives them back for a failure that comes later.
func (m *ResourceManager) enslavePorts(ports []memberPort, master netlink.Link) (undo func(), err error) {
	var touched []memberPort
	undo = func() {
		for _, p := range touched {
			m.restoreMaster(p)
		}
	}
	for _, p := range ports {
		if p.link.Attrs().MasterIndex == master.Attrs().Index {
			continue
		}
		// The kernel releases the port from its master before the new one
		// can refuse it, so the port that fails is given back too.
		touched = append(touched, p)
		if err := enslave(p.link, master, true); err != nil {
			undo()
			return func() {}, err
		}
	}
	return undo, nil
}

// restoreMaster gives a port back the master it had when it was resolved. A
// failure is logged: the caller already returns the error that led here.
func (m *ResourceManager) restoreMaster(p memberPort) {
	var err error
	if prev := p.link.Attrs().MasterIndex; prev != 0 {
		err = netlink.LinkSetMasterByIndex(p.link, prev)
	} else {
		err = netlink.LinkSetNoMaster(p.link)
	}
	if err != nil {
		m.logger.Warn("cannot give a member port back to the master it had before a failed create",
			zap.String("member", p.name), zap.Int("master_ifindex", p.link.Attrs().MasterIndex), zap.Error(err))
	}
}

// removeFailedDevice deletes the device a failed create made.
func (m *ResourceManager) removeFailedDevice(name string) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return
	}
	if err := netlink.LinkDel(link); err != nil {
		m.logger.Warn("cannot remove the device of a failed create", zap.String("name", name), zap.Error(err))
	}
}
