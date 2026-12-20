package netresource

import (
	"errors"
	"fmt"
	"slices"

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
	err   error        // the lookup failed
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
// member. Either way a warning names both devices. A failed lookup of a
// shared port or its master is an error, not a port or master that is gone:
// the choice is for good. So is one of any declared member, which may be
// another record's port under an altname. A runtime member's is not: it must
// not block the boot, and is never taken from another master. Called by
// Reconcile with m.mu held.
func (m *ResourceManager) settleSharedMembersLocked() error {
	for _, p := range m.recordedPortsLocked() {
		shared := slices.ContainsFunc(p.lists, func(l memberList) bool { return l.device != p.lists[0].device })
		declared := slices.ContainsFunc(p.lists, func(l memberList) bool { return !l.runtime })
		if p.err != nil && (shared || declared) {
			return fmt.Errorf("member %s of %s lookup: %w", p.name, p.lists[0].device, p.err)
		}
		if !shared {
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
// records name them. Two names of one port (an altname) are one port. Each
// name is looked up once, so one whose lookup fails is still one port. The
// caller holds m.mu.
func (m *ResourceManager) recordedPortsLocked() []*sharedPort {
	var out []*sharedPort
	byIndex := map[int]*sharedPort{}
	byName := map[string]*sharedPort{}
	for _, l := range m.memberListsLocked() {
		for _, name := range *l.names {
			p := byName[name]
			if p == nil {
				p = &sharedPort{name: name}
				link, err := linkByName(name)
				switch {
				case err == nil:
					p.link = link
					if same := byIndex[link.Attrs().Index]; same != nil {
						p = same
					} else {
						byIndex[link.Attrs().Index] = p
						out = append(out, p)
					}
				case errors.As(err, &netlink.LinkNotFoundError{}):
					out = append(out, p)
				default:
					p.err = err
					out = append(out, p)
				}
				byName[name] = p
			}
			p.lists = append(p.lists, l)
		}
	}
	return out
}

// holder returns the device that keeps the port, and whether it has it now.
func (p *sharedPort) holder() (device string, hasIt bool, err error) {
	if p.link != nil && p.link.Attrs().MasterIndex != 0 {
		master, err := linkByIndex(p.link.Attrs().MasterIndex)
		if err != nil && !errors.As(err, &netlink.LinkNotFoundError{}) {
			return "", false, fmt.Errorf("master of member %s lookup: %w", p.name, err)
		}
		if err == nil {
			// The record under the master's own name comes before one under
			// an altname of it.
			for _, name := range linkNames(master) {
				if slices.ContainsFunc(p.lists, func(l memberList) bool { return l.device == name }) {
					return name, true, nil
				}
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
