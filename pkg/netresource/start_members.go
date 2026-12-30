package netresource

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// ConfigPorts is what the config says about ports.
type ConfigPorts struct {
	Members map[string][]string // of each bridge and VRF device, by device name
	ACs     []ConfigAC
	IRBs    []ConfigIRB
}

// ConfigAC is an AC the config declares.
type ConfigAC struct {
	VRF, Interface string
	VLAN           uint16
}

// ConfigIRB is an IRB the config declares on the bridge of VRF Owner.
type ConfigIRB struct{ Bridge, Owner, L3VRF string }

// SetConfigPorts records what the config says about ports, so a start can
// tell a recorded member from a port that belongs elsewhere now. Call it
// before Reconcile.
func (m *ResourceManager) SetConfigPorts(c ConfigPorts) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configPorts = c
}

type acKey struct {
	port string
	vlan uint16
}

// globalVRF is vrf.GlobalVRFName: the underlay, no tenant.
const globalVRF = "global"

// portOwners is what the config and the ACs say about whose the ports are.
type portOwners struct {
	devices map[string][]string // the config's devices by member name
	acs     map[acKey]string    // the tenant VRF of each AC
}

// portOwnersLocked indexes them once for a start. The config's ACs come last:
// the start moves an AC the config declares from the VRF the state file has it
// in. Callers hold m.mu.
func (m *ResourceManager) portOwnersLocked() portOwners {
	o := portOwners{devices: map[string][]string{}, acs: map[acKey]string{}}
	for device, members := range m.configPorts.Members {
		for _, port := range members {
			o.devices[port] = append(o.devices[port], device)
		}
	}
	add := func(vrf, port string, vlan uint16) {
		delete(o.acs, acKey{port, vlan})
		if vrf != globalVRF {
			o.acs[acKey{port, vlan}] = vrf
		}
	}
	if m.state.VrfObjects != nil {
		for _, v := range m.state.VrfObjects.Entries {
			for _, ac := range v.RuntimeACs {
				add(v.Name, ac.Interface, ac.VLAN)
			}
		}
	}
	for _, ac := range m.configPorts.ACs {
		add(ac.VRF, ac.Interface, ac.VLAN)
	}
	return o
}

// devicesOf returns the devices the config names the port as a member of.
func (o portOwners) devicesOf(p memberPort) []string {
	var out []string
	for _, name := range p.names() {
		out = append(out, o.devices[name]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// acVRFsOf returns the VRFs the port has its AC in: the untagged AC on one of
// its names, or for a VLAN device the AC of that VLAN on its parent. A tagged
// AC on the port itself does not count, since a trunk carries the VLANs of
// several VRFs. With an error the parent's AC is not known.
func (o portOwners) acVRFsOf(port netlink.Link) ([]string, error) {
	var out []string
	find := func(l netlink.Link, vlan uint16) {
		for _, name := range linkNames(l) {
			if vrf, ok := o.acs[acKey{name, vlan}]; ok {
				out = append(out, vrf)
			}
		}
	}
	find(port, 0)
	// The ifindex of a parent in another network namespace says nothing here.
	if v, ok := port.(*netlink.Vlan); ok && v.ParentIndex != 0 && v.NetNsID < 0 {
		parent, err := linkByIndex(v.ParentIndex)
		if err != nil {
			return out, fmt.Errorf("parent of VLAN device %s lookup: %w", v.Name, err)
		}
		find(parent, uint16(v.VlanId))
	}
	return out, nil
}

// tableOfLocked returns the VRF's table by its record or the config, 0 when it
// has no device. Callers hold m.mu.
func (m *ResourceManager) tableOfLocked(vrf string) uint32 {
	for _, v := range m.state.VRFs {
		if v.Name == vrf {
			return v.TableID
		}
	}
	table, _ := m.configTable(vrf)
	return table
}

// servesLocked reports whether a port of the list's device can have its AC in
// vrf: the device's own VRF, one on the same table, the L3 VRF of the bridge's
// IRB (or the VRF of a bridge whose IRB is in this one), or a VRF that has the
// bridge as a member. It counts what the config adds in this start. The owner
// of a bridge recorded before the VRF field is not known: any VRF may be it.
// Callers hold m.mu; it is asked only about a port with an AC and no master.
func (m *ResourceManager) servesLocked(l memberList, vrf string) bool {
	if l.vrf == "" || l.vrf == vrf {
		return true
	}
	if table := m.tableOfLocked(vrf); table != 0 && table == m.tableOfLocked(l.vrf) {
		return true
	}
	serves := func(bridge, owner, l3 string) bool {
		return l.bridge && bridge == l.device && l3 == vrf || !l.bridge && l3 == l.vrf && owner == vrf
	}
	for _, irb := range m.state.IRBs {
		owner := irb.OwnerVRF
		if owner == "" {
			owner = m.bridgeOwnerLocked(irb.BridgeName)
		}
		if serves(irb.BridgeName, owner, irb.L3VRF) {
			return true
		}
	}
	if slices.ContainsFunc(m.configPorts.IRBs, func(irb ConfigIRB) bool { return serves(irb.Bridge, irb.Owner, irb.L3VRF) }) {
		return true
	}
	return l.bridge && m.hasBridgeLocked(vrf, l.device)
}

// hasBridgeLocked reports whether the bridge is a member of the VRF's device:
// by its record, by the config, or on the host. Callers hold m.mu.
func (m *ResourceManager) hasBridgeLocked(vrf, bridge string) bool {
	if slices.Contains(m.configPorts.Members[vrf], bridge) ||
		slices.ContainsFunc(m.state.VRFs, func(v ManagedVrf) bool { return v.Name == vrf && slices.Contains(v.Members, bridge) }) {
		return true
	}
	link, err := linkByName(bridge)
	if err != nil || link.Attrs().MasterIndex == 0 {
		return false
	}
	device, err := linkByName(vrf)
	return err == nil && device.Attrs().Index == link.Attrs().MasterIndex
}

// deviceIndexes looks up the ifindex of a device that records members, once
// for each: 0 when there is no device of the name.
type deviceIndexes map[string]deviceIndex

type deviceIndex struct {
	index int
	err   error
}

func (d deviceIndexes) of(name string) (int, error) {
	r, seen := d[name]
	if !seen {
		link, err := linkByName(name)
		switch {
		case err == nil:
			r.index = link.Attrs().Index
		case !errors.As(err, &netlink.LinkNotFoundError{}):
			r.err = err
		}
		d[name] = r
	}
	return r.index, r.err
}

// leaveForeignLocked drops the port from the records of the devices it does
// not belong to any more. Across a restart only the names tell a port from
// another one that came up under them, so they are checked against what the
// config, the host and the ACs say:
//   - a member the config names stays in the records of the config's devices
//     only, since the config is applied at every start,
//   - a port with a master that is none of the recording devices stays there,
//   - a port without a master, whose AC is in a VRF a recording device does
//     not serve (servesLocked), is not joined to that device.
//
// It runs before the tables are checked: another tenant's port must not hold
// this one's table open for its L2 circuit. Callers hold m.mu.
func (m *ResourceManager) leaveForeignLocked(p *sharedPort, owners portOwners, devices deviceIndexes) {
	if p.link == nil {
		return
	}
	port := memberPort{name: p.name, link: p.link}
	leave := func(foreign func(memberList) bool, why string, fields func(memberList) []zap.Field) {
		p.lists = slices.DeleteFunc(p.lists, func(l memberList) bool {
			if !foreign(l) {
				return false
			}
			m.leaveLocked(l, port, why, fields(l)...)
			return true
		})
	}
	if configured := owners.devicesOf(port); len(configured) > 0 {
		leave(func(l memberList) bool { return !slices.Contains(configured, l.device) },
			"the config makes a recorded member one of another device; dropping it from the record",
			func(memberList) []zap.Field { return []zap.Field{zap.Strings("config_device", configured)} })
		return
	}
	if master := p.link.Attrs().MasterIndex; master != 0 {
		for _, l := range p.lists {
			// After a failed lookup planStart decides.
			if self, err := devices.of(l.device); err != nil || self == master {
				return
			}
		}
		for _, l := range p.lists {
			m.leaveInMasterLocked(l, port)
		}
		p.lists = nil
		return
	}
	vrfs, err := owners.acVRFsOf(p.link)
	if err != nil {
		m.logger.Warn("cannot tell whether the AC of a recorded member is in another VRF",
			zap.String("member", p.name), zap.Error(err))
	}
	if len(vrfs) == 0 {
		return
	}
	leave(func(l memberList) bool {
		return !slices.ContainsFunc(vrfs, func(vrf string) bool { return m.servesLocked(l, vrf) })
	}, "a recorded member has no master, and its AC is in another VRF; not joining it and dropping it from the record. "+
		"If it belongs to the recorded device, move the AC and join it again",
		func(l memberList) []zap.Field {
			return []zap.Field{zap.Strings("ac_vrf", vrfs), zap.String("join", m.joinCommandLocked(l, port))}
		})
}

// planStart is planMembers for the create-time members a record lists, at a
// start. device is the record's, nil when it has to be made. Only a port the
// config names for it is taken from another master, as at every start: any
// other one is left there and leaves the record, as at a repeated create
// (planRecorded). leaveForeignLocked has looked at the masters already; this
// is right before the ports are joined. Callers hold m.mu.
func (m *ResourceManager) planStart(l memberList, device netlink.Link) (memberPlan, error) {
	plan, err := planMembers(slices.Clone(*l.names))
	if err != nil {
		return plan, err
	}
	self := 0
	if device != nil {
		self = device.Attrs().Index
	}
	configured := m.configPorts.Members[l.device]
	plan.ports = slices.DeleteFunc(plan.ports, func(p memberPort) bool {
		master := p.link.Attrs().MasterIndex
		if master == 0 || master == self ||
			slices.ContainsFunc(p.names(), func(n string) bool { return slices.Contains(configured, n) }) {
			return false
		}
		m.leaveInMasterLocked(l, p)
		return true
	})
	return plan, nil
}

// leaveInMasterLocked drops a port from the list because it has another
// master. Callers hold m.mu.
func (m *ResourceManager) leaveInMasterLocked(l memberList, p memberPort) {
	index, name := p.link.Attrs().MasterIndex, ""
	if master, err := linkByIndex(index); err == nil {
		name = master.Attrs().Name
	}
	m.leaveLocked(l, p, "a recorded member has another master now; leaving it there and dropping it from the record",
		zap.String("master", name), zap.Int("master_ifindex", index), zap.String("join", m.joinCommandLocked(l, p)))
}

// leaveLocked drops the port from the list, with one warning also when the
// list has it under several names. The state file follows once the start is
// complete (StartComplete). Callers hold m.mu.
func (m *ResourceManager) leaveLocked(l memberList, p memberPort, why string, fields ...zap.Field) {
	names, before := p.names(), len(m.leftMembers)
	*l.names = slices.DeleteFunc(*l.names, func(n string) bool {
		if !slices.Contains(names, n) {
			return false
		}
		m.leftMembers = append(m.leftMembers, leftMember{l.device, l.runtime, n})
		return true
	})
	if len(m.leftMembers) == before {
		return
	}
	m.logger.Warn(why, append([]zap.Field{zap.String("member", p.name), zap.String("recorded_in", l.device)}, fields...)...)
}

// leftMember is a member a start dropped from a record.
type leftMember struct {
	device  string
	runtime bool
	name    string
}

// StartComplete saves what the start dropped from the records
// (withLeftMembers). Call it once nothing can fail the start any more.
func (m *ResourceManager) StartComplete() {
	m.mu.Lock()
	left := len(m.leftMembers)
	m.leftMembers = nil
	m.mu.Unlock()
	if left == 0 {
		return
	}
	if err := m.persist(); err != nil {
		m.logger.Warn("the members the start dropped are still in the state file; the next successful save drops them", zap.Error(err))
	}
}

// withLeftMembersLocked is the state as the file gets it. Until the start is
// complete, the members it dropped are still in there: what named the port
// elsewhere may be the very mistake in the config that fails the start, and
// the next one must find the record. A port another record has got meanwhile
// is not put back. Callers hold m.mu.
func (m *ResourceManager) withLeftMembersLocked() *ManagedState {
	if len(m.leftMembers) == 0 {
		return m.state
	}
	s := *m.state
	s.Bridges, s.VRFs = slices.Clone(s.Bridges), slices.Clone(s.VRFs)
	lists := memberLists(&s)
	recorded := map[string]bool{}
	for _, l := range lists {
		for _, name := range *l.names {
			recorded[name] = true
		}
	}
	for _, left := range m.leftMembers {
		i := slices.IndexFunc(lists, func(l memberList) bool { return l.device == left.device && l.runtime == left.runtime })
		if i >= 0 && !recorded[left.name] {
			*lists[i].names = append(slices.Clip(*lists[i].names), left.name)
		}
	}
	return &s
}

// joinCommandLocked is the command that puts the port into the list's device
// and its record again. Callers hold m.mu.
func (m *ResourceManager) joinCommandLocked(l memberList, p memberPort) string {
	port, vrf := p.link.Attrs().Name, l.vrf
	if vrf == "" {
		vrf = l.device
	}
	if l.runtime {
		cmd := fmt.Sprintf("vinbero vrf bridge-member-add --vrf %s --interface %s", vrf, port)
		if p.link.Attrs().MasterIndex != 0 {
			// It refuses a port with another master.
			cmd = fmt.Sprintf("ip link set dev %s nomaster && %s", port, cmd)
		}
		return cmd
	}
	for _, b := range m.state.Bridges {
		if l.bridge && b.Name == l.device {
			return fmt.Sprintf("vinbero vrf bridge-attach --vrf %s --name %s --bd-id %d --members %s", vrf, b.Name, b.BdID, port)
		}
	}
	for _, v := range m.state.VRFs {
		if v.Name == l.device {
			cmd := fmt.Sprintf("vinbero vrf create --name %s --table-id %d --members %s", v.Name, v.TableID, port)
			if m.startOptOutLocked(v) {
				cmd += " --no-unreachable-default"
			}
			return cmd
		}
	}
	return ""
}
