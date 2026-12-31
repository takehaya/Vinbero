package netresource

import (
	"errors"
	"fmt"
	"slices"
	"strings"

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
// before Reconcile. StartComplete forgets all but the members: the records
// have what the config added by then, and commands may change that.
func (m *ResourceManager) SetConfigPorts(c ConfigPorts) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configPorts = c
}

// ACLookup returns the tenant VRFs whose ACs classify the frames of one VLAN
// (0: untagged) of a port, given all its names and its ifindex.
type ACLookup func(names []string, index int, vlan uint16) []string

// SetACLookup installs the lookup of the ACs there are now, for the creates
// after the config's VRFs are applied: the config may declare one that was
// removed since. It is called without m.mu.
func (m *ResourceManager) SetACLookup(lookup ACLookup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acLookup = lookup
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
	vrfsOf  ACLookup
}

// portOwnersLocked indexes them once for a start. The config's ACs come last:
// the start moves an AC the config declares from the VRF the state file has it
// in. Callers hold m.mu.
func (m *ResourceManager) portOwnersLocked() portOwners {
	acs := map[acKey]string{}
	o := portOwners{devices: map[string][]string{}, vrfsOf: func(names []string, _ int, vlan uint16) (vrfs []string) {
		for _, name := range names {
			if vrf, ok := acs[acKey{name, vlan}]; ok {
				vrfs = append(vrfs, vrf)
			}
		}
		return vrfs
	}}
	for device, members := range m.configPorts.Members {
		for _, port := range members {
			o.devices[port] = append(o.devices[port], device)
		}
	}
	add := func(vrf, port string, vlan uint16) {
		delete(acs, acKey{port, vlan})
		if vrf != globalVRF {
			acs[acKey{port, vlan}] = vrf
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

// acOwners is portOwners for a create: the ACs there are now, or the start's
// while it applies the config's VRFs, before SetACLookup.
func (m *ResourceManager) acOwners() portOwners {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.acLookup != nil {
		return portOwners{vrfsOf: m.acLookup}
	}
	return m.portOwnersLocked()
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

// acVRFsOf returns the VRFs of the ACs that classify the port's own frames:
// the untagged AC on each of its names, and for a VLAN device the AC of that
// VLAN on its parent, since XDP there looks {parent, VLAN} up before the
// kernel hands the frame to the VLAN device. The parent of stacked VLAN
// devices is one itself, and XDP on each of them sees the outermost tag there
// is at that point: the frames of p.100.200 are {p.100, 200} on p.100 and
// {p, 100} on p, never {p, 200}. A tagged AC on the port itself does not
// count: a trunk carries the VLANs of several VRFs. With an error the ACs of
// the parents are not all known.
func (o portOwners) acVRFsOf(port netlink.Link) ([]string, error) {
	var out []string
	find := func(l netlink.Link, vlan uint16) {
		for _, vrf := range o.vrfsOf(linkNames(l), l.Attrs().Index, vlan) {
			if !slices.Contains(out, vrf) {
				out = append(out, vrf)
			}
		}
	}
	find(port, 0)
	for range maxVLANDepth {
		v, ok := port.(*netlink.Vlan)
		// The ifindex of a parent in another network namespace says nothing here.
		if !ok || v.ParentIndex == 0 || v.NetNsID >= 0 {
			break
		}
		parent, err := linkByIndex(v.ParentIndex)
		if err != nil {
			return out, fmt.Errorf("parent of VLAN device %s lookup: %w", v.Name, err)
		}
		find(parent, uint16(v.VlanId))
		port = parent
	}
	return out, nil
}

// maxVLANDepth is the kernel's limit of stacked devices (MAX_NEST_DEV). It
// ends a walk that devices made and deleted meanwhile lead in a circle.
const maxVLANDepth = 8

// portACVRFs is acVRFsOf, with a warning when a lookup fails.
func (m *ResourceManager) portACVRFs(o portOwners, p memberPort) []string {
	vrfs, err := o.acVRFsOf(p.link)
	if err != nil {
		m.logger.Warn("cannot tell whether the AC of a recorded member is in another VRF",
			zap.String("member", p.name), zap.Error(err))
	}
	return vrfs
}

// tableOfLocked returns the VRF's table by its record, or by the config while
// the start applies that; 0 when it has no device. Callers hold m.mu.
func (m *ResourceManager) tableOfLocked(vrf string) uint32 {
	for _, v := range m.state.VRFs {
		if v.Name == vrf {
			return v.TableID
		}
	}
	if m.startComplete {
		return 0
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
// by its record, by the config while the start applies that, or on the host.
// Callers hold m.mu.
func (m *ResourceManager) hasBridgeLocked(vrf, bridge string) bool {
	if !m.startComplete && slices.Contains(m.configPorts.Members[vrf], bridge) ||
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
	if configured := owners.devicesOf(port); len(configured) > 0 {
		p.lists = slices.DeleteFunc(p.lists, func(l memberList) bool {
			if slices.Contains(configured, l.device) {
				return false
			}
			m.leaveLocked(l, port, "the config makes a recorded member one of another device; dropping it from the record",
				"the config makes it a member of "+strings.Join(configured, ", "), zap.Strings("config_device", configured))
			return true
		})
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
	p.acVRFs = m.portACVRFs(owners, port)
	m.leaveOtherVRFsPortLocked(p, port)
}

// otherVRFsLocked returns those of the VRFs with an AC of a port without a
// master (acVRFsOf) that the device recording the port does not serve. It is
// the rule for every join by a record, at a start and at a repeated create or
// attach: one such VRF keeps the port out, whatever the other ACs say. Each AC
// classifies all frames the device would get from this port, so none outweighs
// another. That holds for an untagged AC in the recorded VRF and the parent's
// AC of the VLAN in another one as well as the other way round, and for ACs of
// two VRFs on two names of the port, which fail the start later. Tagged ACs on
// the port are not among them: a trunk with the VLANs of several VRFs is
// joined by its record. Callers hold m.mu.
func (m *ResourceManager) otherVRFsLocked(l memberList, acVRFs []string) []string {
	return slices.DeleteFunc(slices.Clone(acVRFs), func(vrf string) bool { return m.servesLocked(l, vrf) })
}

// otherVRFs is otherVRFsLocked for a create. A port that the config declares
// for the device is joined whatever its ACs, as at a start, which has looked
// at the config before it asks.
func (m *ResourceManager) otherVRFs(l memberList, p memberPort, acVRFs []string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.inConfigLocked(l, p) {
		return nil
	}
	return m.otherVRFsLocked(l, acVRFs)
}

// inConfigLocked reports whether the config declares the port as a member of
// the list's device. Callers hold m.mu.
func (m *ResourceManager) inConfigLocked(l memberList, p memberPort) bool {
	configured := m.configPorts.Members[l.device]
	return slices.ContainsFunc(p.names(), func(n string) bool { return slices.Contains(configured, n) })
}

// leaveOtherVRFsPortLocked is leaveForeignLocked for a port without a master.
// Callers hold m.mu.
func (m *ResourceManager) leaveOtherVRFsPortLocked(p *sharedPort, port memberPort) {
	type foreign struct {
		list memberList
		vrfs []string // of the ACs its device does not serve
	}
	var left []foreign
	p.lists = slices.DeleteFunc(p.lists, func(l memberList) bool {
		vrfs := m.otherVRFsLocked(l, p.acVRFs)
		if len(vrfs) > 0 {
			left = append(left, foreign{l, vrfs})
		}
		return len(vrfs) > 0
	})
	for _, f := range left {
		var keptIn []zap.Field
		if len(p.lists) > 0 {
			keptIn = append(keptIn, zap.String("kept_in", p.heir()))
		}
		m.leaveInOtherVRFLocked(f.list, port, f.vrfs, keptIn...)
	}
}

// leaveInOtherVRFLocked drops a port from the list because of its ACs in vrfs
// (otherVRFsLocked). Callers hold m.mu.
func (m *ResourceManager) leaveInOtherVRFLocked(l memberList, p memberPort, vrfs []string, fields ...zap.Field) {
	m.leaveLocked(l, p, "a recorded member has no master, and its AC is in another VRF; not joining it and dropping it from the record. "+
		"If it belongs to the recorded device, move the AC (in the config, if that declares it) and join it again, or declare the port in the config: "+
		"with the AC where it is, a join by command lasts only until the next reboot of the host",
		"its AC is in VRF "+strings.Join(vrfs, ", "),
		slices.Concat([]zap.Field{zap.Strings("ac_vrf", vrfs)}, m.rejoinLocked(l, p, vrfs), fields)...)
}

// leavePlannedLocked drops the ports planRecorded left out from the record of
// the device, as a start does. The call has succeeded by now: one that fails
// drops nothing. Callers hold m.mu.
func (m *ResourceManager) leavePlannedLocked(plan memberPlan) {
	lists := m.memberListsLocked()
	for _, left := range plan.left {
		i := slices.IndexFunc(lists, func(l memberList) bool {
			return l.device == left.list.device && l.bridge == left.list.bridge && l.runtime == left.list.runtime
		})
		if i < 0 {
			continue
		}
		left.list.names = lists[i].names
		if len(left.vrfs) > 0 {
			m.leaveInOtherVRFLocked(left.list, left.port, left.vrfs)
		} else {
			m.leaveInMasterLocked(left.list, left.port)
		}
	}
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
	plan.ports = slices.DeleteFunc(plan.ports, func(p memberPort) bool {
		master := p.link.Attrs().MasterIndex
		if master == 0 || master == self || m.inConfigLocked(l, p) {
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
	reason := "it has another master, " + name
	if name == "" {
		reason = fmt.Sprintf("it has another master, ifindex %d", index)
	}
	m.leaveLocked(l, p, "a recorded member has another master now; leaving it there and dropping it from the record", reason,
		append([]zap.Field{zap.String("master", name), zap.Int("master_ifindex", index)}, m.rejoinLocked(l, p, nil)...)...)
}

// leaveLocked drops the port from the list, with one warning also when the
// list has it under several names. DroppedMembers reports it with the reason,
// and the state file follows once the start is complete (StartComplete).
// Callers hold m.mu.
func (m *ResourceManager) leaveLocked(l memberList, p memberPort, why, reason string, fields ...zap.Field) {
	names, before := p.names(), len(m.leftMembers)
	*l.names = slices.DeleteFunc(*l.names, func(n string) bool {
		if !slices.Contains(names, n) {
			return false
		}
		m.leftMembers = append(m.leftMembers, leftMember{
			DroppedMember: DroppedMember{Device: l.device, Name: n, Reason: reason},
			bridge:        l.bridge, runtime: l.runtime, names: names,
		})
		return true
	})
	if len(m.leftMembers) == before {
		return
	}
	if !m.startComplete {
		m.startDropped = true
	}
	m.logger.Warn(why, append([]zap.Field{zap.String("member", p.name), zap.String("recorded_in", l.device)}, fields...)...)
}

// DroppedMember is a member that the start of this run, or a create or attach
// repeated since, dropped from the record of a bridge or VRF device, because
// the port belongs elsewhere.
type DroppedMember struct{ Device, Name, Reason string }

// leftMember is a DroppedMember with the list it was in and all names of its
// port.
type leftMember struct {
	DroppedMember
	bridge  bool
	runtime bool
	names   []string
}

// DroppedMembers returns the dropped members, without the ports that another
// record kept at the start, that joined a device since, or that were
// explicitly removed from the bridge.
func (m *ResourceManager) DroppedMembers() []DroppedMember {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []DroppedMember
	for _, left := range m.leftMembers {
		out = append(out, left.DroppedMember)
	}
	return out
}

// portJoinedLocked forgets that the port of these names was dropped: a device
// has it now, and it may leave that one on purpose. Callers hold m.mu.
func (m *ResourceManager) portJoinedLocked(names []string) {
	m.leftMembers = slices.DeleteFunc(m.leftMembers, func(left leftMember) bool {
		return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(left.names, n) })
	})
}

// deviceDeletedLocked forgets the members dropped from the device's record:
// the next device of the name has nothing to do with them. Callers
// hold m.mu.
func (m *ResourceManager) deviceDeletedLocked(device string) {
	m.leftMembers = slices.DeleteFunc(m.leftMembers, func(left leftMember) bool { return left.Device == device })
}

func recordedNames(lists []memberList) map[string]bool {
	recorded := map[string]bool{}
	for _, l := range lists {
		for _, name := range *l.names {
			recorded[name] = true
		}
	}
	return recorded
}

// StartComplete saves what the start dropped from the records
// (withLeftMembersLocked), and forgets the ports another record kept. Call it
// once nothing can fail the start any more.
func (m *ResourceManager) StartComplete() {
	m.mu.Lock()
	save := m.startDropped
	m.startDropped = false
	recorded := recordedNames(m.memberListsLocked())
	m.leftMembers = slices.DeleteFunc(m.leftMembers, func(left leftMember) bool {
		return slices.ContainsFunc(left.names, func(n string) bool { return recorded[n] })
	})
	m.startComplete = true
	m.configPorts = ConfigPorts{Members: m.configPorts.Members}
	m.mu.Unlock()
	if !save {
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
	if m.startComplete || len(m.leftMembers) == 0 {
		return m.state
	}
	s := *m.state
	s.Bridges, s.VRFs = slices.Clone(s.Bridges), slices.Clone(s.VRFs)
	lists := memberLists(&s)
	recorded := recordedNames(lists)
	for _, left := range m.leftMembers {
		i := slices.IndexFunc(lists, func(l memberList) bool {
			return l.device == left.Device && l.bridge == left.bridge && l.runtime == left.runtime
		})
		if i >= 0 && !recorded[left.Name] {
			*lists[i].names = append(slices.Clip(*lists[i].names), left.Name)
		}
	}
	return &s
}

// rejoinLocked are the log fields that say how the port gets back into the
// list's device: by command, and at every start by the config. acVRFs are the
// VRFs of its ACs the device does not serve; a bridge serves one of them as a
// member of that VRF's device, but the port's record is gone, so it takes the
// command too. Callers hold m.mu.
func (m *ResourceManager) rejoinLocked(l memberList, p memberPort, acVRFs []string) []zap.Field {
	port, vrf, key := p.link.Attrs().Name, l.vrf, "members"
	if l.bridge {
		key = "bridge.members"
	}
	if vrf == "" {
		vrf = l.device
	}
	config := fmt.Sprintf("add %s to %s of VRF %s", port, key, vrf)
	if l.bridge && len(acVRFs) == 1 && m.tableOfLocked(acVRFs[0]) != 0 {
		config += fmt.Sprintf("; or add %s to members of VRF %s and run the join command", l.device, acVRFs[0])
	}
	return []zap.Field{zap.String("join", m.joinCommandLocked(l, p)), zap.String("in_config", config)}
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
			no := v.OptedOut()
			if !m.startComplete {
				no = m.startOptOutLocked(v)
			}
			if no {
				cmd += " --no-unreachable-default"
			}
			return cmd
		}
	}
	return ""
}
