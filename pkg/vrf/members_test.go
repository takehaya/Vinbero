package vrf

import (
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// SnapshotLinks tries a listing the kernel interrupts (a link changed while
// it ran) again, so a port coming or going does not fail the check that
// reads the host's interfaces.
func TestSnapshotLinksRetriesInterruptedDump(t *testing.T) {
	orig := listLinks
	t.Cleanup(func() { listLinks = orig })
	calls := 0
	listLinks = func() ([]netlink.Link, error) {
		calls++
		if calls == 1 {
			return nil, netlink.ErrDumpInterrupted
		}
		return nil, nil
	}
	if _, err := SnapshotLinks(); err != nil {
		t.Fatalf("SnapshotLinks after an interrupted dump: %v", err)
	}
	if calls < 2 {
		t.Errorf("the listing ran %d times, want it tried again", calls)
	}
}

// membersFixture: vrf-a (device ifindex 10, closed) has as members an
// attached port with its untagged AC (eth3), an attached port without one
// (eth2), a VLAN subinterface of the attached eth1 covered by {eth1, 100}
// (eth1.100) and one that is not (eth1.200), and a dummy, a bridge and an
// SVI that XDP never sees. vrf-open (ifindex 20) opted out.
func membersFixture(t *testing.T) (*Manager, Links) {
	t.Helper()
	m := NewManager()
	for _, d := range []struct {
		name string
		dev  Device
	}{
		{"vrf-a", Device{TableID: 100, Ifindex: 10}},
		{"vrf-open", Device{TableID: 200, Ifindex: 20, NoUnreachableDefault: true}},
	} {
		if _, err := m.SetDevice(d.name, d.dev); err != nil {
			t.Fatal(err)
		}
	}
	for _, ac := range []AC{{Interface: "eth3"}, {Interface: "eth1", VLAN: 100}} {
		if _, err := m.AddAC("vrf-a", ac); err != nil {
			t.Fatal(err)
		}
	}
	links := Links{
		1:  {Name: "eth1", XDP: true},
		2:  {Name: "eth2", XDP: true, Master: 10},
		3:  {Name: "eth3", XDP: true, Master: 10},
		4:  {Name: "eth1.100", Master: 10, VLANOf: 1, VLANID: 100},
		5:  {Name: "eth1.200", Master: 10, VLANOf: 1, VLANID: 200},
		6:  {Name: "lo-a", Master: 10},
		7:  {Name: "br-a", Master: 10},
		8:  {Name: "br-a.5", Master: 10, VLANOf: 7, VLANID: 5},
		9:  {Name: "eth9", XDP: true, Master: 20},
		10: {Name: "vrf-a", IsVrf: true, VrfTable: 100},
		20: {Name: "vrf-open", IsVrf: true, VrfTable: 200},
		11: {Name: "eth11", XDP: true},
	}
	return m, links
}

// Only ports the data plane classifies count: an attached member without
// its untagged AC, and a VLAN subinterface of an attached port without its
// {parent, VLAN} AC. Dummies, bridges and SVIs are not reported, nor is a
// VRF that opted out, nor anything while the tables are open.
func TestMembersWithoutAC(t *testing.T) {
	m, links := membersFixture(t)
	got := m.MembersWithoutAC(links, "")
	var names []string
	for _, g := range got {
		names = append(names, g.VRF+"/"+g.Interface)
	}
	if !slices.Equal(names, []string{"vrf-a/eth2", "vrf-a/eth1.200"}) {
		t.Errorf("uncovered = %v, want vrf-a/eth2 and vrf-a/eth1.200", names)
	}
	if got[1].AC != (AC{Interface: "eth1", VLAN: 200}) {
		t.Errorf("eth1.200 needs %+v, want {eth1 200}", got[1].AC)
	}
	if len(m.MembersWithoutAC(links, "vrf-open")) != 0 {
		t.Error("an opted-out VRF reported members")
	}
	m.SetTablesClosed(false)
	if len(m.MembersWithoutAC(links, "")) != 0 {
		t.Error("open tables reported members")
	}
}

// One warning per uncovered member, naming the VRF and the port.
func TestWarnMembersWithoutAC(t *testing.T) {
	m, links := membersFixture(t)
	core, logs := observer.New(zap.WarnLevel)
	m.WarnMembersWithoutAC(links, "vrf-a", zap.New(core))
	got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All()
	if len(got) != 2 || got[0].ContextMap()["interface"] != "eth2" || got[0].ContextMap()["vrf"] != "vrf-a" {
		t.Errorf("warnings = %v, want eth2 and eth1.200 in vrf-a", logs.All())
	}
}

// An L2 circuit counts as on a closed VRF's port only when the port's
// master is a managed VRF whose table ends in the unreachable default.
func TestL2CircuitsOnClosedVRFs(t *testing.T) {
	m, links := membersFixture(t)
	got := m.L2CircuitsOnClosedVRFs(links, []uint32{2, 9, 11, 2})
	if len(got) != 1 || got[0].Interface != "eth2" || got[0].VRF != "vrf-a" {
		t.Errorf("circuits = %+v, want only eth2 in vrf-a (eth9 is in an opted-out VRF, eth11 in none)", got)
	}
	if name, ok := m.ClosedVRFOfPort(links, 3); !ok || name != "vrf-a" {
		t.Errorf("ClosedVRFOfPort(eth3) = %q %v", name, ok)
	}
	if _, ok := m.ClosedVRFOfPort(links, 9); ok {
		t.Error("ClosedVRFOfPort(eth9) is closed, but vrf-open opted out")
	}
	m.SetTablesClosed(false)
	if len(m.L2CircuitsOnClosedVRFs(links, []uint32{2})) != 0 {
		t.Error("open tables reported a circuit")
	}
}

// Closedness belongs to the table: a VRF that opted out but shares its table
// with one that did not is closed too, for the L2 check, the member report
// and the create check.
func TestClosedByTable(t *testing.T) {
	m := NewManager()
	if _, err := m.SetDevice("vrf-x", Device{TableID: 600, Ifindex: 30}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetDevice("vrf-y", Device{TableID: 600, Ifindex: 31, NoUnreachableDefault: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetDevice("vrf-z", Device{TableID: 700, Ifindex: 32, NoUnreachableDefault: true}); err != nil {
		t.Fatal(err)
	}
	links := Links{
		5:  {Name: "eth5", XDP: true, Master: 31},
		6:  {Name: "eth6", XDP: true, Master: 32},
		7:  {Name: "eth7", XDP: true, Master: 33},
		30: {Name: "vrf-x", IsVrf: true, VrfTable: 600},
		31: {Name: "vrf-y", IsVrf: true, VrfTable: 600},
		32: {Name: "vrf-z", IsVrf: true, VrfTable: 700},
		33: {Name: "vrf-raw", IsVrf: true, VrfTable: 600}, // not managed by Vinbero
	}
	if name, ok := m.ClosedVRFOfPort(links, 5); !ok || name != "vrf-y" {
		t.Errorf("ClosedVRFOfPort(eth5) = %q %v, want vrf-y closed through table 600", name, ok)
	}
	if name, ok := m.ClosedVRFOfPort(links, 7); !ok || name != "vrf-raw" {
		t.Errorf("ClosedVRFOfPort(eth7) = %q %v, want the unmanaged vrf-raw closed through table 600", name, ok)
	}
	if _, ok := m.ClosedVRFOfPort(links, 6); ok {
		t.Error("eth6 is in vrf-z, alone on its opted-out table 700, and must not be closed")
	}
	got := m.MembersWithoutAC(links, "")
	if len(got) != 1 || got[0].VRF != "vrf-y" || got[0].Interface != "eth5" {
		t.Errorf("uncovered = %+v, want vrf-y/eth5 only", got)
	}
	if len(m.L2CircuitsOnClosedVRFs(links, []uint32{5, 6, 7})) != 2 {
		t.Error("the circuits on eth5 and eth7 are not both reported")
	}
	if !m.TableClosedAfterCreate(600, true) || m.TableClosedAfterCreate(700, true) || !m.TableClosedAfterCreate(800, false) {
		t.Error("TableClosedAfterCreate: want 600 closed for an opt-out, 700 open, 800 closed without one")
	}
}

// A table the boot held open for an L2 headend circuit is open whatever its
// VRFs ask for: no member is reported, a port on it is not closed, a create
// on it does not close it, and the circuit is reported for the table.
func TestTableHeldOpen(t *testing.T) {
	m := NewManager()
	if _, err := m.SetDevice("vrf-x", Device{TableID: 600, Ifindex: 30}); err != nil {
		t.Fatal(err)
	}
	links := Links{
		5:  {Name: "eth5", XDP: true, Master: 30},
		30: {Name: "vrf-x", IsVrf: true, VrfTable: 600},
	}
	if _, ok := m.ClosedVRFOfPort(links, 5); !ok || !m.TableClosed(600) {
		t.Fatal("table 600 is not closed before it is held open")
	}
	m.SetTablesHeldOpen(func() map[uint32]string { return map[uint32]string{600: "L2 headend circuit {eth5, vlan 0}"} })
	if _, ok := m.ClosedVRFOfPort(links, 5); ok || m.TableClosed(600) || m.TableClosedAfterCreate(600, false) {
		t.Error("a held-open table counts as closed")
	}
	if got := m.MembersWithoutAC(links, ""); len(got) != 0 {
		t.Errorf("members reported on a held-open table: %+v", got)
	}
	if got := m.TableHeldOpen(600); got != "L2 headend circuit {eth5, vlan 0}" || m.TableHeldOpen(700) != "" {
		t.Errorf("TableHeldOpen = %q", got)
	}
}

// A create whose device is made but whose record is not saved still
// attaches the facet: the table it closes counts as closed, and its
// members are checked.
func TestCreateDeviceUnsavedCountsAsClosed(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-x": 30}, unsaved: true}
	if _, err := m.CreateDevice("vrf-x", Device{TableID: 600}, ops); err == nil {
		t.Fatal("CreateDevice reported success with the record unsaved")
	}
	if !m.TableClosed(600) {
		t.Error("table 600 is not closed after the device and its routes were made")
	}
	links := Links{5: {Name: "eth5", XDP: true, Master: 30}, 30: {Name: "vrf-x", IsVrf: true, VrfTable: 600}}
	if _, ok := m.ClosedVRFOfPort(links, 5); !ok {
		t.Error("a port of the unsaved device does not count as closed")
	}
}

// Local SIDs take the packets of a port XDP runs on that is enslaved to a
// managed VRF's device and whose untagged packets are in the global VRF, in
// an open VRF as in a closed one: eth9 (open) and eth2 (closed). eth3 has
// its untagged AC; a VLAN subinterface is looked up on its parent, which is
// in no VRF; eth11 is in no VRF. Default deny keeps a port without an AC out
// of the global VRF.
func TestSIDPortsWithoutAC(t *testing.T) {
	m, links := membersFixture(t)
	got := m.SIDPortsWithoutAC(links)
	want := []SIDPort{{VRF: "vrf-a", Interface: "eth2", Closed: true}, {VRF: "vrf-open", Interface: "eth9"}}
	if !slices.Equal(got, want) {
		t.Errorf("ports = %+v, want %+v", got, want)
	}
	m.SetTablesClosed(false)
	if got := m.SIDPortsWithoutAC(links); len(got) != 2 || got[0].Closed {
		t.Errorf("open tables: ports = %+v, want both, neither closed", got)
	}
	if _, err := m.AddAC("vrf-open", AC{Interface: "eth9"}); err != nil {
		t.Fatal(err)
	}
	if got := m.SIDPortsWithoutAC(links); len(got) != 1 || got[0].Interface != "eth2" {
		t.Errorf("eth9 with its AC: ports = %+v, want only eth2", got)
	}
	m.SetPolicy(Policy{DefaultDeny: true})
	if got := m.SIDPortsWithoutAC(links); len(got) != 0 {
		t.Errorf("default deny: ports = %+v, want none", got)
	}
}

// One warning per such port that WarnMembersWithoutAC does not name: eth9
// in the open VRF. eth2 is named there. A closed VRF's port that its own
// untagged AC covers is named here once a global AC takes some of its
// packets.
func TestWarnSIDPorts(t *testing.T) {
	m, links := membersFixture(t)
	warned := func() []string {
		t.Helper()
		core, logs := observer.New(zap.WarnLevel)
		m.WarnSIDPorts(links, zap.New(core))
		var out []string
		for _, e := range logs.FilterMessageSnippet("is not an access circuit:").All() {
			out = append(out, e.ContextMap()["vrf"].(string)+"/"+e.ContextMap()["interface"].(string))
		}
		return out
	}
	if got := warned(); !slices.Equal(got, []string{"vrf-open/eth9"}) {
		t.Errorf("warnings = %v, want vrf-open/eth9", got)
	}
	if _, err := m.AddAC(GlobalVRFName, AC{Interface: "eth3", VLAN: 100}); err != nil {
		t.Fatal(err)
	}
	if got := warned(); !slices.Equal(got, []string{"vrf-a/eth3", "vrf-open/eth9"}) {
		t.Errorf("eth3 with a global tagged AC: warnings = %v, want vrf-a/eth3 and vrf-open/eth9", got)
	}
}

// A port counts when the global VRF owns any of its ACs, even with a
// tenant's untagged AC: those tagged packets reach local SIDs. ACs are
// matched by the ifindex the last reconcile programmed, so an AC naming an
// altname of the port covers it.
func TestSIDPortsWithoutACMatchesTheDataPlane(t *testing.T) {
	m, links := membersFixture(t)
	if _, err := m.AddAC("vrf-a", AC{Interface: "eth2"}); err != nil {
		t.Fatal(err)
	}
	if got := m.SIDPortsWithoutAC(links); len(got) != 1 || got[0].Interface != "eth9" {
		t.Fatalf("eth2 with its tenant AC: ports = %+v, want only eth9", got)
	}
	if _, err := m.AddAC(GlobalVRFName, AC{Interface: "eth2", VLAN: 100}); err != nil {
		t.Fatal(err)
	}
	if got := m.SIDPortsWithoutAC(links); len(got) != 2 || got[0].Interface != "eth2" {
		t.Errorf("eth2 with a global tagged AC: ports = %+v, want eth2 and eth9", got)
	}
	if _, err := m.AddAC("vrf-open", AC{Interface: "uplink9"}); err != nil {
		t.Fatal(err)
	}
	names := map[string]uint32{"uplink9": 9}
	for i, l := range links {
		names[l.Name] = i
	}
	if err := m.Reconcile(resolver(names), &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if got := m.SIDPortsWithoutAC(links); len(got) != 1 || got[0].Interface != "eth2" {
		t.Errorf("eth9 covered through its altname: ports = %+v, want only eth2", got)
	}
}

// A port is not listed when its master's ifindex, recorded for a managed
// VRF, now belongs to a link that is not that VRF's device.
func TestSIDPortsWithoutACNeedsTheVRFDevice(t *testing.T) {
	m, links := membersFixture(t)
	links[20] = LinkInfo{Name: "br-new"}
	if got := m.SIDPortsWithoutAC(links); len(got) != 1 || got[0].Interface != "eth2" {
		t.Errorf("ifindex 20 reused by a bridge: ports = %+v, want only eth2", got)
	}
	links[20] = LinkInfo{Name: "vrf-other", IsVrf: true, VrfTable: 300}
	if got := m.SIDPortsWithoutAC(links); len(got) != 1 || got[0].Interface != "eth2" {
		t.Errorf("ifindex 20 reused by another VRF: ports = %+v, want only eth2", got)
	}
}

func setDevices(t *testing.T, m *Manager, devs map[string]Device) {
	t.Helper()
	for name, d := range devs {
		d.NoUnreachableDefault = true
		if _, err := m.SetDevice(name, d); err != nil {
			t.Fatal(err)
		}
	}
}

func wantSIDPorts(t *testing.T, got []SIDPort, want ...string) {
	t.Helper()
	var names []string
	for _, p := range got {
		names = append(names, p.VRF+"/"+p.Interface)
	}
	if !slices.Equal(names, want) {
		t.Errorf("ports = %v, want %v", names, want)
	}
}

// A record whose device went outside Vinbero keeps its ifindex. When the
// kernel gives it to a new VRF's device on the same table, the port is
// named under the new VRF: the stale record, though it sorts after the new
// one, matches no live link by name.
func TestSIDPortsWithoutACIgnoresAStaleRecord(t *testing.T) {
	m := NewManager()
	setDevices(t, m, map[string]Device{
		"z-old": {TableID: 100, Ifindex: 20},
		"a-new": {TableID: 100, Ifindex: 20},
	})
	links := Links{
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "a-new", IsVrf: true, VrfTable: 100},
	}
	wantSIDPorts(t, m.SIDPortsWithoutAC(links), "a-new/eth9")

	// A link that took the name on another table, or that is no VRF
	// device, is not the VRF's device.
	links[20] = LinkInfo{Name: "z-old", IsVrf: true, VrfTable: 200}
	wantSIDPorts(t, m.SIDPortsWithoutAC(links))
	links[20] = LinkInfo{Name: "z-old"}
	wantSIDPorts(t, m.SIDPortsWithoutAC(links))
}

// vinberod adopts the link a lookup by the VRF's name finds, which may be
// an altname. Such a VRF's ports are named, wherever its device now is.
func TestSIDPortsWithoutACFindsTheDeviceByAltname(t *testing.T) {
	m := NewManager()
	setDevices(t, m, map[string]Device{"tenant-production": {TableID: 100, Ifindex: 30}})
	links := Links{
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "vrf0", AltNames: []string{"tenant-production"}, IsVrf: true, VrfTable: 100},
	}
	wantSIDPorts(t, m.SIDPortsWithoutAC(links), "tenant-production/eth9")
}

// Two VRFs on one table: each port is named under the VRF whose device it
// is enslaved to, whatever ifindexes the records stored; and a device two
// records reach (by its name and an altname) gets one VRF.
func TestSIDPortsWithoutACTwoVRFsOnOneTable(t *testing.T) {
	m := NewManager()
	setDevices(t, m, map[string]Device{
		"vrf-a": {TableID: 100, Ifindex: 21},
		"vrf-b": {TableID: 100, Ifindex: 20},
	})
	links := Links{
		8:  {Name: "eth8", XDP: true, Master: 21},
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "vrf-a", IsVrf: true, VrfTable: 100},
		21: {Name: "vrf-b", IsVrf: true, VrfTable: 100},
	}
	wantSIDPorts(t, m.SIDPortsWithoutAC(links), "vrf-b/eth8", "vrf-a/eth9")

	for _, alias := range []string{"a-alias", "z-alias"} {
		t.Run("one device, two names: "+alias, func(t *testing.T) {
			m := NewManager()
			setDevices(t, m, map[string]Device{
				alias:  {TableID: 100, Ifindex: 20},
				"vrf0": {TableID: 100, Ifindex: 20},
			})
			links := Links{
				9:  {Name: "eth9", XDP: true, Master: 20},
				20: {Name: "vrf0", AltNames: []string{alias}, IsVrf: true, VrfTable: 100},
			}
			wantSIDPorts(t, m.SIDPortsWithoutAC(links), "vrf0/eth9")
		})
	}
}

func closedDevices(t *testing.T, m *Manager, devs map[string]Device) {
	t.Helper()
	for name, d := range devs {
		if _, err := m.SetDevice(name, d); err != nil {
			t.Fatal(err)
		}
	}
}

func memberNames(got []MemberWithoutAC) []string {
	var out []string
	for _, f := range got {
		out = append(out, f.VRF+"/"+f.Interface)
	}
	return out
}

// A closed VRF's record whose device went outside Vinbero keeps its
// ifindex; the kernel gave it to a bridge. The bridge's port is no member
// of the VRF: its packets do not reach the VRF's unreachable default.
func TestMembersWithoutACIgnoresAStaleRecord(t *testing.T) {
	m := NewManager()
	closedDevices(t, m, map[string]Device{"vrf-gone": {TableID: 100, Ifindex: 20}})
	links := Links{
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "br0"},
	}
	if got := memberNames(m.MembersWithoutAC(links, "")); len(got) != 0 {
		t.Errorf("members without AC = %v, want none", got)
	}
}

// Two closed VRFs on one table: each port is named under the VRF whose
// device it is enslaved to, whatever ifindexes the records stored.
func TestMembersWithoutACTwoClosedVRFsOnOneTable(t *testing.T) {
	m := NewManager()
	closedDevices(t, m, map[string]Device{
		"vrf-a": {TableID: 100, Ifindex: 21},
		"vrf-b": {TableID: 100, Ifindex: 20},
	})
	links := Links{
		8:  {Name: "eth8", XDP: true, Master: 21},
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "vrf-a", IsVrf: true, VrfTable: 100},
		21: {Name: "vrf-b", IsVrf: true, VrfTable: 100},
	}
	got := memberNames(m.MembersWithoutAC(links, ""))
	if want := []string{"vrf-b/eth8", "vrf-a/eth9"}; !slices.Equal(got, want) {
		t.Errorf("members without AC = %v, want %v", got, want)
	}
}

// A closed VRF adopted through a device's altname keeps its members.
func TestMembersWithoutACFindsTheDeviceByAltname(t *testing.T) {
	m := NewManager()
	closedDevices(t, m, map[string]Device{"tenant-production": {TableID: 100, Ifindex: 20}})
	links := Links{
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "vrf0", AltNames: []string{"tenant-production"}, IsVrf: true, VrfTable: 100},
	}
	got := memberNames(m.MembersWithoutAC(links, ""))
	if want := []string{"tenant-production/eth9"}; !slices.Equal(got, want) {
		t.Errorf("members without AC = %v, want %v", got, want)
	}
}

// A name miss looks at the link at the stored ifindex. Only a VRF device on
// the record's table that no managed VRF names (a device renamed outside
// Vinbero) is reported; in every case nothing is named under the VRF.
func TestDevicesNotFoundByName(t *testing.T) {
	port := LinkInfo{Name: "eth9", XDP: true, Master: 20}
	for _, tc := range []struct {
		name  string
		devs  map[string]Device
		at20  *LinkInfo
		want  []DeviceNotFoundByName
		named []string // SIDPortsWithoutAC and MembersWithoutAC
	}{
		{"renamed on the same table", map[string]Device{"blue": {TableID: 100, Ifindex: 20}},
			&LinkInfo{Name: "blue-renamed", IsVrf: true, VrfTable: 100},
			[]DeviceNotFoundByName{{VRF: "blue", Device: "blue-renamed", Ifindex: 20}}, nil},
		{"reused by a link that is no VRF device", map[string]Device{"blue": {TableID: 100, Ifindex: 20}},
			&LinkInfo{Name: "br0"}, nil, nil},
		{"reused by a VRF on another table", map[string]Device{"blue": {TableID: 100, Ifindex: 20}},
			&LinkInfo{Name: "other", IsVrf: true, VrfTable: 200}, nil, nil},
		{"reused by another managed VRF's device", map[string]Device{
			"z-old": {TableID: 100, Ifindex: 20}, "a-new": {TableID: 100, Ifindex: 20}},
			&LinkInfo{Name: "a-new", IsVrf: true, VrfTable: 100}, nil, []string{"a-new/eth9"}},
		{"nothing at the stored ifindex", map[string]Device{"blue": {TableID: 100, Ifindex: 20}},
			nil, nil, nil},
		{"found by name elsewhere; an unmanaged VRF on its table at the stored ifindex",
			map[string]Device{"blue": {TableID: 100, Ifindex: 20}},
			&LinkInfo{Name: "unmanaged", IsVrf: true, VrfTable: 100}, nil, []string{"blue/eth8"}},
		{"found by an altname", map[string]Device{"blue": {TableID: 100, Ifindex: 20}},
			&LinkInfo{Name: "vrf0", AltNames: []string{"blue"}, IsVrf: true, VrfTable: 100},
			nil, []string{"blue/eth9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager()
			closedDevices(t, m, tc.devs)
			links := Links{9: port}
			if tc.name == "found by name elsewhere; an unmanaged VRF on its table at the stored ifindex" {
				links[8] = LinkInfo{Name: "eth8", XDP: true, Master: 21}
				links[21] = LinkInfo{Name: "blue", IsVrf: true, VrfTable: 100}
			}
			if tc.at20 != nil {
				links[20] = *tc.at20
			}
			if got := m.DevicesNotFoundByName(links, ""); !slices.Equal(got, tc.want) {
				t.Errorf("DevicesNotFoundByName = %v, want %v", got, tc.want)
			}
			var sid []string
			for _, p := range m.SIDPortsWithoutAC(links) {
				sid = append(sid, p.VRF+"/"+p.Interface)
			}
			if !slices.Equal(sid, tc.named) {
				t.Errorf("SID ports = %v, want %v", sid, tc.named)
			}
			if got := memberNames(m.MembersWithoutAC(links, "")); !slices.Equal(got, tc.named) {
				t.Errorf("members without AC = %v, want %v", got, tc.named)
			}
		})
	}
}

// The warning names the VRF, the link and its ifindex, once; only limits it.
func TestWarnDevicesNotFoundByName(t *testing.T) {
	m := NewManager()
	closedDevices(t, m, map[string]Device{
		"blue": {TableID: 100, Ifindex: 20},
		"red":  {TableID: 200, Ifindex: 30},
	})
	links := Links{
		20: {Name: "blue-renamed", IsVrf: true, VrfTable: 100},
		30: {Name: "red-renamed", IsVrf: true, VrfTable: 200},
	}
	core, logs := observer.New(zap.WarnLevel)
	m.WarnDevicesNotFoundByName(links, "blue", zap.New(core))
	all := logs.FilterMessageSnippet("VRF device not found by name").All()
	if len(all) != 1 || all[0].ContextMap()["vrf"] != "blue" || all[0].ContextMap()["device"] != "blue-renamed" {
		t.Errorf("warnings = %v, want one for blue naming blue-renamed", logs.All())
	}
}
