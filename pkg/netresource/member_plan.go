package netresource

import (
	"fmt"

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
	ports     []memberPort // the ports to enslave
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
