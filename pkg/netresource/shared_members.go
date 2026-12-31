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
	name        string
	link        netlink.Link // nil when the port is not on the host
	err         error        // the first lookup error among this port's names
	errName     string       // the name whose lookup returned err
	errDevice   string       // the device that recorded errName
	declaredErr bool         // a declared member's lookup failed
	acVRFs      []string     // the VRFs of its ACs (acVRFsOf), when it has no master
	lists       []memberList
}

// settleMembersLocked drops every recorded port from the records of devices it
// does not belong to any more (leaveForeignLocked), and leaves it in the
// records of one device. A state file written before a move dropped the port
// from its old record (dropFromOthersLocked) can list it twice, and restoring
// both would give it to whichever comes last. The device that has the port now
// keeps it.
//
// When none of them has it, as after a reboot of the host, the record of the
// VRF its AC is in keeps it (heir). Either way a warning names both devices. A
// failed lookup of a shared port or its master is an error, not a port or
// master that is gone: the choice is for good. So is one of any declared
// member, which may be another record's port under an altname. A runtime
// member's failed lookup does not block the boot when it is the only device
// recording that port, since it is never taken from another master; when
// another record's successful lookup identifies it via linkNames as the same
// port, it is grouped as a shared port and stops the boot. Called by Reconcile
// with m.mu held.
func (m *ResourceManager) settleMembersLocked() error {
	owners, devices := m.portOwnersLocked(), deviceIndexes{}
	for _, p := range m.recordedPortsLocked() {
		if p.err != nil && (p.shared() || p.declaredErr) {
			return fmt.Errorf("member %s of %s lookup: %w", p.errName, p.errDevice, p.err)
		}
		m.leaveForeignLocked(p, owners, devices)
		if !p.shared() {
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

type memberLookup struct {
	link netlink.Link
	err  error
}

// lookupRecordedPorts looks up every distinct member name in lists once and
// indexes every resolved link by all of its names (primary and altnames).
func lookupRecordedPorts(lists []memberList) (map[string]memberLookup, map[string]netlink.Link) {
	res := map[string]memberLookup{}
	byAlias := map[string]netlink.Link{}
	for _, l := range lists {
		for _, name := range *l.names {
			if _, seen := res[name]; seen {
				continue
			}
			link, err := linkByName(name)
			switch {
			case err == nil:
				res[name] = memberLookup{link: link}
				if _, ok := byAlias[name]; !ok {
					byAlias[name] = link
				}
				for _, alias := range linkNames(link) {
					if _, ok := byAlias[alias]; !ok {
						byAlias[alias] = link
					}
				}
			case errors.As(err, &netlink.LinkNotFoundError{}):
				res[name] = memberLookup{}
			default:
				res[name] = memberLookup{err: err}
			}
		}
	}
	return res, byAlias
}

// recordedPortsLocked groups the member lists by port, in the order the
// records name them. Two names of one port (an altname) are one port,
// including when one name's lookup failed and another name's lookup returned
// it in linkNames. Each name is looked up once, so one whose lookup fails is
// still one port. The caller holds m.mu.
func (m *ResourceManager) recordedPortsLocked() []*sharedPort {
	lists := m.memberListsLocked()
	res, byAlias := lookupRecordedPorts(lists)
	var out []*sharedPort
	byIndex := map[int]*sharedPort{}
	byName := map[string]*sharedPort{}
	for _, l := range lists {
		for _, name := range *l.names {
			r := res[name]
			link := r.link
			if link == nil {
				link = byAlias[name]
			}
			p := lookupPortGroup(link, name, byIndex, byName)
			if p == nil {
				p = &sharedPort{name: name, link: link}
				if link != nil {
					byIndex[link.Attrs().Index] = p
				} else {
					byName[name] = p
				}
				out = append(out, p)
			}
			if r.err != nil {
				if p.err == nil {
					p.err, p.errName, p.errDevice = r.err, name, l.device
				}
				if !l.runtime {
					p.declaredErr = true
				}
			}
			p.lists = append(p.lists, l)
		}
	}
	return out
}

func lookupPortGroup(link netlink.Link, name string, byIndex map[int]*sharedPort, byName map[string]*sharedPort) *sharedPort {
	if link != nil {
		return byIndex[link.Attrs().Index]
	}
	return byName[name]
}

// shared reports whether more than one device records the port.
func (p *sharedPort) shared() bool {
	return slices.ContainsFunc(p.lists, func(l memberList) bool { return l.device != p.lists[0].device })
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
	return p.heir(), false, nil
}

// heir returns the device that keeps a port none of them has: one of the VRF
// the port's AC is in. Without such a record, or with several, nothing says
// which is the newer one: the port goes where restoring them all would put
// it, the last device that declares it, or the first that has it as a runtime
// member.
func (p *sharedPort) heir() string {
	lists := slices.DeleteFunc(slices.Clone(p.lists), func(l memberList) bool { return !slices.Contains(p.acVRFs, l.vrf) })
	if len(lists) == 0 {
		lists = p.lists
	}
	for _, l := range slices.Backward(lists) {
		if !l.runtime {
			return l.device
		}
	}
	return lists[0].device
}
