package netresource

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// The link lookups, replaced by tests that make them fail.
var (
	linkByName  = netlink.LinkByName
	linkByIndex = netlink.LinkByIndex
)

// sharedPort is a port with the member lists that name it.
type sharedPort struct {
	name  string
	link  netlink.Link // nil when the port is not on the host
	lists []memberList
}

// settleSharedMembersLocked leaves every port in the records of one device. A
// state file written before a move dropped the port from its old record
// (dropFromOthersLocked) can list it twice, and restoring both would give it
// to whichever comes last. The device that has the port now keeps it.
//
// When none of them has it, as after a reboot of the host, nothing says which
// record is the newer one: the port goes where restoring both would put it,
// the last device that declares it, or the first that has it as a runtime
// member. Either way a warning names both devices. A lookup that fails is an
// error, not a port or master that is gone: the choice is for good. Called
// by Reconcile with m.mu held.
func (m *ResourceManager) settleSharedMembersLocked() error {
	ports, err := m.recordedPortsLocked()
	if err != nil {
		return err
	}
	for _, p := range ports {
		if !slices.ContainsFunc(p.lists, func(l memberList) bool { return l.device != p.lists[0].device }) {
			continue
		}
		keep, hasIt, err := p.holder()
		if err != nil {
			return err
		}
		names := []string{p.name}
		if p.link != nil {
			names = append(names, linkNames(p.link)...)
		}
		for _, l := range p.lists {
			if l.device == keep {
				continue
			}
			*l.names = slices.DeleteFunc(*l.names, func(n string) bool { return slices.Contains(names, n) })
			fields := []zap.Field{zap.String("member", p.name), zap.String("kept_in", keep), zap.String("dropped_from", l.device)}
			if hasIt {
				m.logger.Warn("two devices record the same member port; keeping the one that has it now", fields...)
			} else {
				m.logger.Warn("two devices record the same member port and neither has it now; "+
					"check that it belongs to the one it is kept in, and create or attach the other one with the port if not", fields...)
			}
		}
	}
	return nil
}

// recordedPortsLocked groups the member lists by port, in the order the
// records name them. Two names of one port (an altname) are one port. The
// caller holds m.mu.
func (m *ResourceManager) recordedPortsLocked() ([]*sharedPort, error) {
	var out []*sharedPort
	byKey := map[string]*sharedPort{}
	for _, l := range m.memberListsLocked() {
		for _, name := range *l.names {
			key := name
			link, err := linkByName(name)
			switch {
			case err == nil:
				key = "ifindex " + strconv.Itoa(link.Attrs().Index) // no interface name has a space
			case errors.As(err, &netlink.LinkNotFoundError{}):
				link = nil
			default:
				return nil, fmt.Errorf("member %s of %s lookup: %w", name, l.device, err)
			}
			p := byKey[key]
			if p == nil {
				p = &sharedPort{name: name, link: link}
				byKey[key] = p
				out = append(out, p)
			}
			p.lists = append(p.lists, l)
		}
	}
	return out, nil
}

// holder returns the device that keeps the port, and whether it has it now.
func (p *sharedPort) holder() (device string, hasIt bool, err error) {
	if p.link != nil && p.link.Attrs().MasterIndex != 0 {
		master, err := linkByIndex(p.link.Attrs().MasterIndex)
		if err != nil && !errors.As(err, &netlink.LinkNotFoundError{}) {
			return "", false, fmt.Errorf("master of member %s lookup: %w", p.name, err)
		}
		for _, l := range p.lists {
			if err == nil && slices.Contains(linkNames(master), l.device) {
				return l.device, true, nil
			}
		}
	}
	for _, l := range slices.Backward(p.lists) {
		if !l.runtime {
			return l.device, false, nil
		}
	}
	return p.lists[0].device, false, nil
}
