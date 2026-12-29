package bpf

import (
	"net"
	"slices"
)

// A local fdb_map entry keeps, where a remote one keeps its bd_peer index
// (PeerIndex), the VLAN of the circuit its MAC is behind, 0 for none. End.DT2U
// and End.DT2M give an untagged frame to that MAC the circuit's tag before
// they send it to the port, while {oif, VLAN} is still a circuit of the BD
// (src/endpoint/srv6_endpoint_l2.h); an earlier version's entry holds 0. The
// XDP learner knows the circuit the frame came in on. The bridge watcher
// and static FDB requests identify only a port, so they use circuitVlan.

// maxVlanID is the largest VLAN ID. A circuit an earlier version saved with
// a larger one takes no frame, and gives no entry a VLAN.
const maxVlanID = 4095

// l2PortKey is one port of a bridge domain.
type l2PortKey struct {
	bd      uint16
	ifindex uint32
}

// circuitVlan returns the VLAN of the one circuit port ifindex has in BD bd,
// and 0 when it has none or several. It takes
// headendL2Lifecycle, so the caller holds neither it nor a lock taken
// under it. The circuits are read from headend_l2_map once; when that read
// fails the answer is 0, as for no circuit.
func (m *MapOperations) circuitVlan(bd uint16, ifindex uint32) uint16 {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	if m.circuitVlans == nil && !m.loadCircuitVlansLocked() {
		return 0
	}
	vlans := m.circuitVlans[l2PortKey{bd, ifindex}]
	if len(vlans) != 1 {
		return 0
	}
	return vlans[0]
}

// loadCircuitVlansLocked reads circuitVlans from headend_l2_map. The caller
// holds headendL2Lifecycle.
func (m *MapOperations) loadCircuitVlansLocked() bool {
	byPort := map[l2PortKey][]uint16{}
	var key HeadendL2Key
	var entry HeadendEntry
	it := m.objs.HeadendL2Map.Iterate()
	for it.Next(&key, &entry) {
		if entry.BdId != 0 && key.VlanId <= maxVlanID {
			p := l2PortKey{entry.BdId, key.Ifindex}
			byPort[p] = append(byPort[p], key.VlanId)
		}
	}
	if it.Err() != nil {
		return false
	}
	m.circuitVlans = byPort
	return true
}

// noteCircuitLocked adds circuit {ifindex, vlan} to BD bd in circuitVlans,
// or removes it, once circuitVlans has been read. The caller holds
// headendL2Lifecycle and has written headend_l2_map.
func (m *MapOperations) noteCircuitLocked(bd uint16, ifindex uint32, vlan uint16, add bool) {
	if m.circuitVlans == nil || bd == 0 || vlan > maxVlanID {
		return
	}
	p := l2PortKey{bd, ifindex}
	vlans := slices.DeleteFunc(m.circuitVlans[p], func(v uint16) bool { return v == vlan })
	if add {
		vlans = append(vlans, vlan)
	}
	if len(vlans) == 0 {
		delete(m.circuitVlans, p)
		return
	}
	m.circuitVlans[p] = vlans
}

// LearnedOnSegment checks a port-only takeover after LearnFdb. A VLAN
// of zero can mean an ambiguous port, so check the same circuit index
// used for the learn. A missing index cannot establish shared ownership.
func (m *MapOperations) LearnedOnSegment(bd uint16, mac net.HardwareAddr, esi [ESILen]byte) bool {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	entry, err := m.GetFdb(bd, mac)
	if err != nil || entry == nil || entry.IsRemote != 0 || entry.IsStatic != 0 || entry.Oif == 0 {
		return false
	}
	vlans := m.circuitVlans[l2PortKey{bd, entry.Oif}]
	if len(vlans) != 1 || vlans[0] != entry.PeerIndex {
		return false
	}
	got, err := m.GetHeadendL2Esi(entry.Oif, entry.PeerIndex)
	return err == nil && got == esi && esi != [ESILen]byte{}
}
