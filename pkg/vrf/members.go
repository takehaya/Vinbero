package vrf

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// LinkInfo is what the member and L2-circuit checks need of one interface.
type LinkInfo struct {
	Name string
	// AltNames are the link's alternative names; the kernel resolves a
	// name lookup through them too.
	AltNames []string
	Master   uint32 // ifindex of the master device, 0 for none
	XDP      bool   // an XDP program is attached
	VLANOf   uint32 // a VLAN subinterface: the parent's ifindex (0 otherwise)
	VLANID   uint16
	IsVrf    bool
	VrfName  string
	// VrfTable is a VRF device's routing table (0 for other links).
	VrfTable uint32
}

// Links is one snapshot of the host's interfaces, by ifindex.
type Links map[uint32]LinkInfo

// listLinks lists the host's interfaces; tests replace it.
var listLinks = netlink.LinkList

// linkByName looks an interface up; tests replace it.
var linkByName = netlink.LinkByName

// linkDumpAttempts is how many times a link listing the kernel interrupted
// (a link changed while it ran) is tried.
const linkDumpAttempts = 5

// SnapshotLinks reads every interface once. A listing the kernel interrupts
// is tried again, as the route listings are: a check that reads the ports
// must not fail because a pod's port came or went while it ran.
func SnapshotLinks() (Links, error) {
	var all []netlink.Link
	var err error
	for range linkDumpAttempts {
		if all, err = listLinks(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	out := make(Links, len(all))
	for _, l := range all {
		out[uint32(l.Attrs().Index)] = linkInfoOf(l)
	}
	return out, nil
}

// SnapshotLink reads one interface by name into a single-entry Links map, for
// checking an untagged AC port without dumping every port of the VRF. A
// missing interface returns an empty map and no error.
func SnapshotLink(name string) (Links, error) {
	l, err := linkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return Links{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read link %q: %w", name, err)
	}
	return Links{uint32(l.Attrs().Index): linkInfoOf(l)}, nil
}

// SnapshotLinkByIndex reads one interface by ifindex into a single-entry Links
// map, for checking an untagged AC port (including one renamed since it was
// attached) without dumping every port of the VRF. A missing interface returns
// an empty map and no error.
func SnapshotLinkByIndex(ifindex uint32) (Links, error) {
	l, err := netlink.LinkByIndex(int(ifindex))
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return Links{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read link ifindex %d: %w", ifindex, err)
	}
	return Links{uint32(l.Attrs().Index): linkInfoOf(l)}, nil
}

// SnapshotMembers reads what MembersWithoutAC needs to check the one VRF
// whose device is vrfIfindex: the ports of that device, and the parents of
// the VLAN subinterfaces among them. The kernel is asked for the device's
// ports only (IFLA_MASTER); a kernel that ignores the filter sends every
// link, and the others are dropped here. A parent is read by its ifindex,
// and one that is gone is left out, as a full snapshot would leave it out.
func SnapshotMembers(vrfIfindex uint32) (Links, error) {
	return snapshotMembers(vrfIfindex, dumpPorts, netlink.LinkByIndex)
}

func snapshotMembers(vrfIfindex uint32, ports func(uint32) ([]netlink.Link, error), byIndex func(int) (netlink.Link, error)) (Links, error) {
	all, err := ports(vrfIfindex)
	if err != nil {
		return nil, fmt.Errorf("list the ports of ifindex %d: %w", vrfIfindex, err)
	}
	out := Links{}
	for _, l := range all {
		if a := l.Attrs(); uint32(a.MasterIndex) == vrfIfindex {
			out[uint32(a.Index)] = linkInfoOf(l)
		}
	}
	var parents []uint32
	for _, l := range out {
		if _, held := out[l.VLANOf]; l.VLANOf != 0 && !held && !slices.Contains(parents, l.VLANOf) {
			parents = append(parents, l.VLANOf)
		}
	}
	for _, i := range parents {
		l, err := byIndex(int(i))
		var gone netlink.LinkNotFoundError
		switch {
		case errors.As(err, &gone):
			continue
		case err != nil:
			return nil, fmt.Errorf("read the parent ifindex %d of a VLAN port: %w", i, err)
		}
		out[i] = linkInfoOf(l)
	}
	return out, nil
}

// dumpPorts lists the links whose master is vrfIfindex, as the kernel
// filters them (a kernel without the filter lists every link).
func dumpPorts(vrfIfindex uint32) ([]netlink.Link, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_DUMP)
	req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	req.AddData(nl.NewRtAttr(unix.IFLA_MASTER, nl.Uint32Attr(vrfIfindex)))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	if err != nil {
		return nil, err
	}
	out := make([]netlink.Link, 0, len(msgs))
	for _, m := range msgs {
		l, err := netlink.LinkDeserialize(nil, m)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func linkInfoOf(l netlink.Link) LinkInfo {
	a := l.Attrs()
	info := LinkInfo{Name: a.Name, AltNames: a.AltNames, Master: uint32(a.MasterIndex)}
	if a.Xdp != nil && a.Xdp.Attached {
		info.XDP = true
	}
	if v, ok := l.(*netlink.Vlan); ok {
		info.VLANOf = uint32(a.ParentIndex)
		info.VLANID = uint16(v.VlanId)
	}
	if v, ok := l.(*netlink.Vrf); ok {
		info.IsVrf = true
		info.VrfTable = v.Table
	}
	return info
}

// SetTablesClosed says whether the managed VRF tables end in the
// unreachable default (the data plane can look tenant encapsulations up in
// the main table). The member and L2-circuit checks only matter when they
// do. The default is closed.
func (m *Manager) SetTablesClosed(closed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tablesOpen = !closed
}

// SetTablesHeldOpen installs the lister of the tables the boot left open
// for an L2 headend circuit (netresource.ResourceManager.TablesHeldOpen).
// Such a table has no unreachable default whatever its VRFs ask for, until
// the next start. Call it before the VRFs are restored.
func (m *Manager) SetTablesHeldOpen(fn func() map[uint32]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.heldOpen = fn
}

// TableHeldOpen returns the L2 headend circuit the boot left table open
// for, or "".
func (m *Manager) TableHeldOpen(table uint32) string {
	m.mu.RLock()
	fn := m.heldOpen
	m.mu.RUnlock()
	if fn == nil {
		return ""
	}
	return fn()[table]
}

// TablesClosed reports whether the managed VRF tables end in the
// unreachable default (SetTablesClosed).
func (m *Manager) TablesClosed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.tablesOpen
}

// closedTablesLocked returns the tables that end in the unreachable default:
// a table some managed VRF on it did not opt out of, unless the boot held it
// open (SetTablesHeldOpen). Closedness belongs to the table, not the VRF: a
// VRF that opted out but shares a table with one that did not is closed all
// the same. Callers hold m.mu.
func (m *Manager) closedTablesLocked() map[uint32]bool {
	out := map[uint32]bool{}
	if m.tablesOpen {
		return out
	}
	var held map[uint32]string
	if m.heldOpen != nil {
		held = m.heldOpen()
	}
	for _, v := range m.byName {
		if v.Device == nil || v.Device.TableID == 0 || v.Device.NoUnreachableDefault {
			continue
		}
		if _, ok := held[v.Device.TableID]; !ok {
			out[v.Device.TableID] = true
		}
	}
	return out
}

// closedVRFs returns the managed VRFs whose table ends in the unreachable
// default (closedTablesLocked), by the ifindex of their live device in links
// (vrfDevices). The ifindex a record stored is not read: when the device went
// outside Vinbero, the kernel may have given it to another link.
func (m *Manager) closedVRFs(links Links) map[uint32]VRF {
	m.mu.RLock()
	closed := m.closedTablesLocked()
	m.mu.RUnlock()
	out := map[uint32]VRF{}
	if len(closed) == 0 {
		return out
	}
	for i, v := range vrfDevices(m.List(), links) {
		if closed[v.Device.TableID] {
			out[i] = v
		}
	}
	return out
}

// TableClosedAfterCreate reports whether table ends in the unreachable
// default once a VRF with this setting is created on it: it asks for the
// routes, or another managed VRF on the table has them.
func (m *Manager) TableClosedAfterCreate(table uint32, noUnreachableDefault bool) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.tablesOpen {
		return false
	}
	if m.heldOpen != nil {
		if _, held := m.heldOpen()[table]; held {
			return false
		}
	}
	return !noUnreachableDefault || m.closedTablesLocked()[table]
}

// ClosedTableOf reports whether the VRF named name has a kernel device whose
// table ends in the unreachable default. It reads no link: a caller asks it
// before reading the device (ClosedDevice).
func (m *Manager) ClosedTableOf(name string) bool {
	v, ok := m.Get(name)
	return ok && v.Device != nil && m.TableClosed(v.Device.TableID)
}

// ClosedDevice returns the ifindex of the live kernel device of the VRF named
// name in links, when its table ends in the unreachable default: the one
// device whose ports MembersWithoutAC(links, name) can report. links must
// hold the device (SnapshotLink(name) reads it); a VRF without one has none.
func (m *Manager) ClosedDevice(name string, links Links) (uint32, bool) {
	for ifindex, v := range m.closedVRFs(links) {
		if v.Name == name {
			return ifindex, true
		}
	}
	return 0, false
}

// ClosedVRFOfPort returns the VRF device the port with this ifindex is
// enslaved to and whether that device's table is closed
// (closedTablesLocked). The device may be one Vinbero does not manage: its
// table is closed all the same when a managed VRF on it did not opt out.
func (m *Manager) ClosedVRFOfPort(links Links, ifindex uint32) (string, bool) {
	l, ok := links[ifindex]
	if !ok || l.Master == 0 {
		return "", false
	}
	master, ok := links[l.Master]
	if !ok || !master.IsVrf {
		return "", false
	}
	m.mu.RLock()
	closed := m.closedTablesLocked()[master.VrfTable]
	m.mu.RUnlock()
	return master.Name, closed
}

// WarnMasterless logs a port just attached that is recorded on a bridge or
// VRF device but has no master, as a port deleted and created again. The
// record cannot tell whose port it is now, so joining it is left to the
// operator. The walk covers every VRF's members, once per attach.
func (m *Manager) WarnMasterless(port LinkInfo) {
	if port.Master != 0 {
		return
	}
	names := append([]string{port.Name}, port.AltNames...)
	recorded := func(member string) bool { return slices.Contains(names, member) }
	warn := func(vrf, master, join string) {
		m.logger.Warn("Attached a port that has no master, but is recorded as a member of a bridge or VRF device. "+
			"XDP classifies it by its ACs only, and packets it passes to the kernel stay outside that device. "+
			"If the port still belongs there, join it again; the next start of vinberod does so too, unless the port's AC is in another VRF",
			zap.String("interface", port.Name), zap.String("vrf", vrf), zap.String("recorded_master", master), zap.String("join", join))
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.byName {
		if v.Device != nil && slices.ContainsFunc(v.Device.Members, recorded) {
			warn(v.Name, v.Name, fmt.Sprintf("ip link set dev %s master %s", port.Name, v.Name))
		}
		if v.Bridge != nil && slices.ContainsFunc(v.Bridge.Members, recorded) {
			warn(v.Name, v.Bridge.Name, fmt.Sprintf("vinbero vrf bridge-member-add --vrf %s --interface %s", v.Name, port.Name))
		}
	}
}

// TableClosed reports whether table ends in the unreachable default now.
func (m *Manager) TableClosed(table uint32) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.closedTablesLocked()[table]
}

// MemberWithoutAC is a port of a VRF's kernel device, attached to the data
// plane, whose packets are not classified to that VRF.
type MemberWithoutAC struct {
	VRF       string
	Interface string
	// AC is the access circuit that would cover it: {Interface, 0} for a
	// port XDP runs on, {parent, VLAN} for a VLAN subinterface of one.
	AC AC
}

// MembersWithoutAC returns, for every VRF whose table ends in the
// unreachable default, the member ports the data plane classifies to
// another VRF: a member XDP runs on without the AC {member, 0}, or a VLAN
// subinterface of a port XDP runs on without the AC {parent, VLAN}. Their
// packets are in the global VRF, so their encapsulation looks the outer
// header up on the port, which goes to the VRF table and stops at the
// unreachable default. Members XDP never sees (a dummy, a bridge, an SVI)
// are not reported. An AC covers the port whose ifindex ingress_vrf_map has
// for it (acsByIfindex), so one the last reconcile skipped covers none, also
// when an interface has its name again. only, when set, limits the check to
// that VRF.
func (m *Manager) MembersWithoutAC(links Links, only string) []MemberWithoutAC {
	var out []MemberWithoutAC
	closed := m.closedVRFs(links)
	acs := m.acsByIfindex(m.List(), links)
	ifindexes := make([]uint32, 0, len(links))
	for i := range links {
		ifindexes = append(ifindexes, i)
	}
	slices.Sort(ifindexes)
	for _, i := range ifindexes {
		l := links[i]
		v, ok := closed[l.Master]
		if !ok || (only != "" && v.Name != only) {
			continue
		}
		var want AC
		port := i
		switch {
		case l.XDP:
			want = AC{Interface: l.Name}
		case l.VLANOf != 0 && links[l.VLANOf].XDP:
			port = l.VLANOf
			want = AC{Interface: links[l.VLANOf].Name, VLAN: l.VLANID}
		default:
			continue
		}
		if id, ok := acs[port][want.VLAN]; !ok || id != v.ID {
			out = append(out, MemberWithoutAC{VRF: v.Name, Interface: l.Name, AC: want})
		}
	}
	return out
}

// WarnMembersWithoutAC logs one warning per member reported by
// MembersWithoutAC.
func (m *Manager) WarnMembersWithoutAC(links Links, only string, lg *zap.Logger) {
	for _, f := range m.MembersWithoutAC(links, only) {
		logMemberWithoutAC(lg, f)
	}
}

// WarnMembersWithoutACFor logs one warning per member reported by
// MembersWithoutAC whose missing access circuit matches ac, or (when ifindex
// is non-zero and present in links) whose interface name is links[ifindex].Name
// with the same VLAN (handling an interface renamed since it was attached).
func (m *Manager) WarnMembersWithoutACFor(links Links, only string, ac AC, ifindex uint32, lg *zap.Logger) {
	var renamed AC
	hasRenamed := false
	if ifindex != 0 {
		if l, ok := links[ifindex]; ok {
			renamed = AC{Interface: l.Name, VLAN: ac.VLAN}
			hasRenamed = true
		}
	}
	for _, f := range m.MembersWithoutAC(links, only) {
		if f.AC == ac || (hasRenamed && f.AC == renamed) {
			logMemberWithoutAC(lg, f)
		}
	}
}

func logMemberWithoutAC(lg *zap.Logger, f MemberWithoutAC) {
	lg.Warn("VRF member port is not an access circuit of its VRF: packets from it are in the global VRF, "+
		"and their encapsulation is dropped at the VRF table's unreachable default; "+
		"make the port an AC of the VRF (vinbero vrf ac-add / vrfs.entries[].acs) or opt the VRF out (no_unreachable_default)",
		zap.String("vrf", f.VRF), zap.String("interface", f.Interface),
		zap.String("ac_interface", f.AC.Interface), zap.Uint16("ac_vlan", f.AC.VLAN))
}

// SIDPort is a port XDP runs on, enslaved to the device of a managed VRF,
// that carries packets in the global VRF, where local SIDs take them.
type SIDPort struct {
	VRF       string
	Interface string
	// Closed reports that the VRF's table ends in the unreachable default.
	Closed bool
}

// SIDPortsWithoutAC returns, for every managed VRF with a kernel device, the
// member ports XDP runs on that carry packets in the global VRF: the global
// VRF owns one of the port's ACs (any VLAN), or no VRF owns its untagged AC
// {port, 0} and the ingress policy does not deny it, so its untagged packets,
// and tagged ones without an AC, are in the global VRF. A tagged packet with
// an unknown tag on a port whose untagged AC is a tenant's never reaches a
// local SID. A local SID without a VRF looks such a packet up on the port,
// so the lookup follows the l3mdev rule into the VRF's table, or goes to
// main without the rule. A VLAN subinterface is not listed: XDP runs on its
// parent, and the lookup uses the parent. ACs are matched to ports by
// ifindex, as the data plane does (acsByIfindex).
func (m *Manager) SIDPortsWithoutAC(links Links) []SIDPort {
	m.mu.RLock()
	closed := m.closedTablesLocked()
	m.mu.RUnlock()
	vrfs := m.List()
	byDevice := vrfDevices(vrfs, links)
	acs := m.acsByIfindex(vrfs, links)
	deny := m.Policy().DefaultDeny
	var out []SIDPort
	for _, i := range sortedIfindexes(links) {
		l := links[i]
		v, ok := byDevice[l.Master]
		if !ok || !l.XDP || !inGlobalVRF(acs[i], deny) {
			continue
		}
		out = append(out, SIDPort{VRF: v.Name, Interface: l.Name, Closed: closed[v.Device.TableID]})
	}
	return out
}

// vrfDevices maps the ifindex of each managed VRF's live device to the VRF.
// A VRF's device is named as the VRF: vinberod creates it so, and adopts
// the link a lookup by that name finds, which the kernel resolves through
// altnames too. So a record maps to the link whose name or altname is the
// VRF's, when that link is a VRF device on the record's table; otherwise
// (its device went outside Vinbero, say) it maps to none. The ifindex a
// record stored is not read: the kernel may have given it to another link,
// another VRF's device on the same table included. Records reach one link
// only through different names of it; the record named by its primary
// name, else the first by name, gets it, so each link has one VRF.
func vrfDevices(vrfs []VRF, links Links) map[uint32]VRF {
	byName := make(map[string]uint32, len(links))
	for i, l := range links {
		byName[l.Name] = i
		for _, alt := range l.AltNames {
			byName[alt] = i
		}
	}
	out := map[uint32]VRF{}
	for _, v := range vrfs { // in name order
		i, ok := byName[v.Name]
		if !ok || v.Device == nil {
			continue
		}
		l := links[i]
		if !l.IsVrf || l.VrfTable != v.Device.TableID {
			continue
		}
		if prev, taken := out[i]; taken && (prev.Name == l.Name || v.Name != l.Name) {
			continue
		}
		out[i] = v
	}
	return out
}

// acsByIfindex maps each port's ifindex to its ACs' VLANs and the IDs of the
// VRFs that own them, as ingress_vrf_map has them (an AC may name an
// altname), or, before the first reconcile, by the names of the ports.
func (m *Manager) acsByIfindex(vrfs []VRF, links Links) map[uint32]map[uint16]uint32 {
	out := map[uint32]map[uint16]uint32{}
	add := func(ifindex uint32, vlan uint16, id uint32) {
		if out[ifindex] == nil {
			out[ifindex] = map[uint16]uint32{}
		}
		out[ifindex][vlan] = id
	}
	if mapping := m.ingressMapping(); mapping != nil {
		for key, id := range mapping {
			add(key.Ifindex, key.VlanId, id)
		}
		return out
	}
	byName := make(map[string]uint32, len(links))
	for i, l := range links {
		byName[l.Name] = i
	}
	for _, v := range vrfs {
		for _, ac := range v.ACs {
			if i, ok := byName[ac.Interface]; ok {
				add(i, ac.VLAN, v.ID)
			}
		}
	}
	return out
}

// inGlobalVRF reports whether some packets of a port with these ACs (VLAN ->
// owning VRF's ID) are in the global VRF.
func inGlobalVRF(acs map[uint16]uint32, deny bool) bool {
	for _, id := range acs {
		if id == GlobalVRFID {
			return true
		}
	}
	_, untagged := acs[0]
	return !untagged && !deny
}

func sortedIfindexes(links Links) []uint32 {
	out := make([]uint32, 0, len(links))
	for i := range links {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// DeviceNotFoundByName is a managed VRF whose device no link is named as,
// while the link at the ifindex its record stored is a VRF device on its
// table that no managed VRF's name names: most likely its device, renamed
// outside Vinbero. Vinbero treats the device as gone (restore and delete
// find it by name too), so the checks skip it.
type DeviceNotFoundByName struct {
	VRF string
	// Device is the link's name now, and Ifindex its ifindex.
	Device  string
	Ifindex uint32
}

// DevicesNotFoundByName returns the managed VRFs whose device is not found
// by name in links but whose stored ifindex holds a VRF device on their
// table that no managed VRF names. The stored ifindex is read only here,
// and nothing is ever named under the VRF from it. A link there that is no
// VRF device, is on another table, or is another managed VRF's device (by
// its name) is not reported, nor is a VRF whose stored ifindex holds no
// link. only, when set, limits the check to that VRF.
func (m *Manager) DevicesNotFoundByName(links Links, only string) []DeviceNotFoundByName {
	vrfs := m.List()
	found := map[string]bool{}
	for _, v := range vrfDevices(vrfs, links) {
		found[v.Name] = true
	}
	var out []DeviceNotFoundByName
	for _, v := range vrfs {
		if v.Device == nil || v.Device.Ifindex == 0 || found[v.Name] || (only != "" && v.Name != only) {
			continue
		}
		l, ok := links[v.Device.Ifindex]
		if !ok || !l.IsVrf || l.VrfTable != v.Device.TableID || m.namesManagedDevice(l) {
			continue
		}
		out = append(out, DeviceNotFoundByName{VRF: v.Name, Device: l.Name, Ifindex: v.Device.Ifindex})
	}
	return out
}

// namesManagedDevice reports whether l's name or an altname is the name of a
// managed VRF with a device: l is that VRF's device.
func (m *Manager) namesManagedDevice(l LinkInfo) bool {
	for _, name := range append([]string{l.Name}, l.AltNames...) {
		if v, ok := m.Get(name); ok && v.Device != nil {
			return true
		}
	}
	return false
}

// WarnDevicesNotFoundByName logs one warning per VRF DevicesNotFoundByName
// reports.
func (m *Manager) WarnDevicesNotFoundByName(links Links, only string, lg *zap.Logger) {
	for _, d := range m.DevicesNotFoundByName(links, only) {
		lg.Warn("VRF device not found by name: the link at the VRF's recorded ifindex is a VRF device on its table "+
			"under another name, likely renamed outside Vinbero; Vinbero treats the VRF's device as gone, so the "+
			"member and SID-port checks skip it, and the next start creates a new device under the VRF's name; "+
			"rename the device back or add the VRF's name as an altname",
			zap.String("vrf", d.VRF), zap.String("device", d.Device), zap.Uint32("ifindex", d.Ifindex))
	}
}

// WarnSIDPorts logs one warning per port SIDPortsWithoutAC lists that
// WarnMembersWithoutAC does not already name: every such port of an open
// VRF, and a closed VRF's port that its own untagged AC covers but whose
// tagged packets of a global AC reach local SIDs.
func (m *Manager) WarnSIDPorts(links Links, lg *zap.Logger) {
	for _, p := range m.SIDPortsNotNamed(links) {
		lg.Warn("VRF member port is not an access circuit: packets from it are in the global VRF, "+
			"and the lookups local SIDs do for them follow the host's rules, into the VRF's table with the l3mdev rule "+
			"and into main without it; make the port an AC of the VRF (vinbero vrf ac-add / vrfs.entries[].acs) "+
			"or take it out of the VRF device",
			zap.String("vrf", p.VRF), zap.String("interface", p.Interface))
	}
}

// SIDPortsNotNamed is SIDPortsWithoutAC without the ports MembersWithoutAC
// lists.
func (m *Manager) SIDPortsNotNamed(links Links) []SIDPort {
	named := map[[2]string]bool{}
	for _, f := range m.MembersWithoutAC(links, "") {
		named[[2]string{f.VRF, f.Interface}] = true
	}
	var out []SIDPort
	for _, p := range m.SIDPortsWithoutAC(links) {
		if !named[[2]string{p.VRF, p.Interface}] {
			out = append(out, p)
		}
	}
	return out
}

// L2CircuitOnClosedVRF is an L2 headend circuit on a port of a VRF whose
// table ends in the unreachable default.
type L2CircuitOnClosedVRF struct {
	VRF       string
	Interface string
}

// L2CircuitsOnClosedVRFs returns the L2 circuit ports (by ifindex) that are
// enslaved to a VRF whose table ends in the unreachable default. Their
// encapsulations and BUM copies are looked up on the port, so in the VRF
// table, where they stop.
func (m *Manager) L2CircuitsOnClosedVRFs(links Links, circuitPorts []uint32) []L2CircuitOnClosedVRF {
	var out []L2CircuitOnClosedVRF
	seen := map[uint32]bool{}
	for _, p := range circuitPorts {
		if seen[p] {
			continue
		}
		seen[p] = true
		if name, ok := m.ClosedVRFOfPort(links, p); ok {
			out = append(out, L2CircuitOnClosedVRF{VRF: name, Interface: links[p].Name})
		}
	}
	return out
}

// WarnL2CircuitsOnClosedVRFs logs one warning per port reported by
// L2CircuitsOnClosedVRFs (ports enslaved outside Vinbero; Vinbero refuses
// to make such a port itself).
func (m *Manager) WarnL2CircuitsOnClosedVRFs(links Links, circuitPorts []uint32, lg *zap.Logger) {
	for _, c := range m.L2CircuitsOnClosedVRFs(links, circuitPorts) {
		lg.Warn("L2 headend circuit on a port of a VRF whose table ends in the unreachable default: its encapsulations "+
			"and BUM copies are looked up in the VRF table and dropped; move the circuit to a port in no VRF (or a bridge port), "+
			"or opt the VRF out (no_unreachable_default)",
			zap.String("vrf", c.VRF), zap.String("interface", c.Interface))
	}
}
