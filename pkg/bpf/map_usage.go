package bpf

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// MapUsage reports the current number of entries and configured capacity
// of one BPF map.
type MapUsage struct {
	Name       string
	Entries    int
	MaxEntries uint32
}

// ReadMapUsage counts live entries and reads MaxEntries for each control-plane
// BPF map in the collection. Array maps (like sid_aux_map) are counted by their
// allocated entries when tracked via their owner map, or by non-zero keys for
// hash/LPM maps.
func (m *MapOperations) ReadMapUsage() ([]MapUsage, error) {
	if m == nil || m.objs == nil {
		return nil, nil
	}
	type namedMap struct {
		name string
		m    *ebpf.Map
	}
	targets := []namedMap{
		{"sid_function_map", m.objs.SidFunctionMap},
		{"headend_v4_map", m.objs.HeadendV4Map},
		{"headend_v6_map", m.objs.HeadendV6Map},
		{"headend_l2_map", m.objs.HeadendL2Map},
		{"fdb_map", m.objs.FdbMap},
		{"bd_peer_map", m.objs.BdPeerMap},
		{"dx2v_map", m.objs.Dx2vMap},
		{"sr_policy_map", m.objs.SrPolicyMap},
		{"ecmp_group_map", m.objs.EcmpGroupMap},
		{"ecmp_path_map", m.objs.EcmpPathMap},
		{"service_ingress_map", m.objs.ServiceIngressMap},
		{"mup_uplink_v4_map", m.objs.MupUplinkV4Map},
		{"mup_uplink_v6_map", m.objs.MupUplinkV6Map},
		{"esi_map", m.objs.EsiMap},
		{"ingress_vrf_map", m.objs.IngressVrfMap},
	}

	out := make([]MapUsage, 0, len(targets)+1)
	for _, t := range targets {
		if t.m == nil {
			continue
		}
		usage, err := measureMapUsage(t.name, t.m)
		if err != nil {
			return nil, err
		}
		out = append(out, usage)
	}
	if m.objs.SidAuxMap != nil {
		usage, err := measureAuxMapUsage(m.objs.SidAuxMap, m.objs.AuxOwnerMap)
		if err != nil {
			return nil, err
		}
		out = append(out, usage)
	}
	return out, nil
}

func measureMapUsage(name string, m *ebpf.Map) (MapUsage, error) {
	info, err := m.Info()
	if err != nil {
		return MapUsage{}, fmt.Errorf("%s info: %w", name, err)
	}
	keyBuf := make([]byte, info.KeySize)
	valBuf := make([]byte, info.ValueSize)
	iter := m.Iterate()
	count := 0
	for iter.Next(&keyBuf, &valBuf) {
		count++
	}
	if err := iter.Err(); err != nil {
		return MapUsage{}, fmt.Errorf("%s iterate: %w", name, err)
	}
	return MapUsage{
		Name:       name,
		Entries:    count,
		MaxEntries: info.MaxEntries,
	}, nil
}

// measureAuxMapUsage counts occupied slots in the fixed-size sid_aux_map
// ARRAY by checking non-empty owner tags in its paired aux_owner_map.
// Slot 0 is the reserved "no aux" sentinel and is excluded from the count.
func measureAuxMapUsage(auxMap, ownerMap *ebpf.Map) (MapUsage, error) {
	info, err := auxMap.Info()
	if err != nil {
		return MapUsage{}, fmt.Errorf("sid_aux_map info: %w", err)
	}
	count := 0
	if ownerMap != nil {
		var idx uint32
		var owner BpfAuxOwner
		iter := ownerMap.Iterate()
		for iter.Next(&idx, &owner) {
			if idx != 0 && owner.Tag[0] != 0 {
				count++
			}
		}
		if err := iter.Err(); err != nil {
			return MapUsage{}, fmt.Errorf("aux_owner_map iterate: %w", err)
		}
	}
	return MapUsage{
		Name:       "sid_aux_map",
		Entries:    count,
		MaxEntries: info.MaxEntries,
	}, nil
}
