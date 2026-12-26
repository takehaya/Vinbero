package bpf

import "slices"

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
// and 0 when it has none or several.
func (m *MapOperations) circuitVlan(bd uint16, ifindex uint32) uint16 {
	return pickCircuitVlan(m.portCircuitVlans(bd, ifindex), 0)
}

// portCircuitVlans returns a copy of the VLANs of the circuits port ifindex
// has in BD bd. It takes headendL2Lifecycle, so the caller holds neither it
// nor a lock taken under it. The circuits are read from headend_l2_map once;
// when that read fails the answer is none.
func (m *MapOperations) portCircuitVlans(bd uint16, ifindex uint32) []uint16 {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	if m.circuitVlans == nil && !m.loadCircuitVlansLocked() {
		return nil
	}
	return slices.Clone(m.circuitVlans[l2PortKey{bd, ifindex}])
}

// pickCircuitVlan returns keep when it is one of vlans, else the only VLAN
// in vlans, else 0. keep is the VLAN an entry on the same port already
// holds (the XDP learner saw the frame's circuit), which a port with
// several circuits cannot tell again.
func pickCircuitVlan(vlans []uint16, keep uint16) uint16 {
	if keep != 0 && slices.Contains(vlans, keep) {
		return keep
	}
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
