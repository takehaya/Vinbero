package bpf

import (
	"iter"
	"net"
	"slices"
)

// A local fdb_map entry keeps, where a remote one keeps its bd_peer index
// (PeerIndex), the VLAN of the circuit its MAC is behind, 0 for none. End.DT2U
// and End.DT2M give an untagged frame to that MAC the circuit's tag before
// they send it to the port, while {oif, VLAN} is still a circuit of the BD
// (src/endpoint/srv6_endpoint_l2.h); an earlier version's entry holds 0. The
// XDP learner and its tc held report know the ingress VLAN. A bridge
// notification or static FDB request gives only the port, so those use
// circuitVlan. LearnTCHeldFdb records a segment report's VLAN directly.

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
	return m.circuitVlanLocked(bd, ifindex)
}

func (m *MapOperations) circuitVlanLocked(bd uint16, ifindex uint32) uint16 {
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

// PortSegment returns the Ethernet Segment of a host known only by its port,
// which is all a local fdb_map entry with VLAN 0 says. esis are the segments
// of the port's circuits in the bridge domain. The host is on a segment only
// if every one of them is on that segment. Otherwise the result is zero, and
// clear is false when the circuits differ. The RT2 exporter, its repair and
// LearnedOnSegment all use this rule: a host one of them puts on the segment
// and another does not would be advertised as moving between its own PEs.
func PortSegment(esis iter.Seq[[ESILen]byte]) (esi [ESILen]byte, clear bool) {
	first := true
	for id := range esis {
		if !first && id != esi {
			return [ESILen]byte{}, false
		}
		esi, first = id, false
	}
	return esi, true
}

// LearnedOnSegment checks the local entry written by LearnFdb or
// LearnTCHeldFdb against the circuit index used for the learn. Without
// an index it answers false, so the takeover advances the sequence.
func (m *MapOperations) LearnedOnSegment(bd uint16, mac net.HardwareAddr, esi [ESILen]byte) bool {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	entry, err := m.GetFdb(bd, mac)
	if err != nil || entry == nil || entry.IsRemote != 0 || entry.IsStatic != 0 || entry.Oif == 0 {
		return false
	}
	vlans := m.circuitVlans[l2PortKey{bd, entry.Oif}]
	if vlan := entry.PeerIndex; vlan != 0 {
		if !slices.Contains(vlans, vlan) {
			return false
		}
		vlans = []uint16{vlan}
	}
	got, _ := PortSegment(func(yield func([ESILen]byte) bool) {
		for _, vlan := range vlans {
			id, err := m.GetHeadendL2Esi(entry.Oif, vlan)
			if err != nil {
				id = [ESILen]byte{}
			}
			if !yield(id) {
				return
			}
		}
	})
	return got == esi && esi != [ESILen]byte{}
}
