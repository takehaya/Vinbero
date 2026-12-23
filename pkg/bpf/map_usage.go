package bpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

// auxReservedSlot is the fixed sentinel slot in sid_aux_map ("no aux").
const auxReservedSlot uint32 = 0

// MapUsage reports the current number of entries and configured capacity
// of one BPF map.
type MapUsage struct {
	Name       string
	Entries    int
	MaxEntries uint32
}

// ReadMapUsage counts live entries and reads MaxEntries for each control-plane
// BPF map in the collection. Hash and LPM maps are counted via BPF_MAP_GET_NEXT_KEY;
// sid_aux_map (an ARRAY map) is counted via non-empty owner tags in aux_owner_map.
// On per-map errors (e.g. concurrent FDB churn), partial results for the remaining
// maps are still returned alongside the joined error.
func (m *MapOperations) ReadMapUsage() ([]MapUsage, error) {
	if m.objs == nil {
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
		{"bd_irb_gw_map", m.objs.BdIrbGwMap},
		{"svi_to_bd_map", m.objs.SviToBdMap},
	}

	out := make([]MapUsage, 0, len(targets)+1)
	var errs []error
	for _, t := range targets {
		if t.m == nil {
			continue
		}
		usage, err := measureMapUsage(t.name, t.m)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, usage)
	}
	if m.objs.SidAuxMap != nil && m.objs.AuxOwnerMap != nil {
		usage, err := measureAuxMapUsage(m.objs.SidAuxMap, m.objs.AuxOwnerMap)
		if err != nil {
			errs = append(errs, err)
		} else {
			out = append(out, usage)
		}
	}
	return out, errors.Join(errs...)
}

func measureMapUsage(name string, m *ebpf.Map) (MapUsage, error) {
	info, err := m.Info()
	if err != nil {
		return MapUsage{}, fmt.Errorf("%s info: %w", name, err)
	}
	cur := make([]byte, info.KeySize)
	next := make([]byte, info.KeySize)
	var prev any
	count := 0
	for {
		err := m.NextKey(prev, next)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
		if err != nil {
			return MapUsage{}, fmt.Errorf("%s next_key: %w", name, err)
		}
		if uint64(count) >= uint64(info.MaxEntries) {
			return MapUsage{}, fmt.Errorf("%s next_key: exceeded max_entries (%d) due to concurrent map churn", name, info.MaxEntries)
		}
		count++
		cur, next = next, cur
		prev = cur
	}
	return MapUsage{
		Name:       name,
		Entries:    count,
		MaxEntries: info.MaxEntries,
	}, nil
}

func measureAuxMapUsage(auxMap, ownerMap *ebpf.Map) (MapUsage, error) {
	info, err := auxMap.Info()
	if err != nil {
		return MapUsage{}, fmt.Errorf("sid_aux_map info: %w", err)
	}
	count := 0
	var idx uint32
	var owner BpfAuxOwner
	iter := ownerMap.Iterate()
	for iter.Next(&idx, &owner) {
		if idx != auxReservedSlot && owner.Tag[0] != 0 {
			count++
		}
	}
	if err := iter.Err(); err != nil {
		return MapUsage{}, fmt.Errorf("aux_owner_map iterate: %w", err)
	}
	return MapUsage{
		Name:       "sid_aux_map",
		Entries:    count,
		MaxEntries: info.MaxEntries,
	}, nil
}
