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
		{"local_prefix_v4_map", m.objs.LocalPrefixV4Map},
		{"local_prefix_v6_map", m.objs.LocalPrefixV6Map},
		{"headend_l2_map", m.objs.HeadendL2Map},
		{"fdb_map", m.objs.FdbMap},
		{"bd_peer_map", m.objs.BdPeerMap},
		{"dx2v_map", m.objs.Dx2vMap},
		{"sr_policy_map", m.objs.SrPolicyMap},
		{"sr_policy_lists_map", m.objs.SrPolicyListsMap},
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

// mapWalkRounds bounds a count's BPF_MAP_GET_NEXT_KEY calls at this many
// times max_entries: room for the walk to start over a few times.
const mapWalkRounds = 4

// measureMapUsage counts the keys of m with BPF_MAP_GET_NEXT_KEY. When the
// key a step starts from was deleted meanwhile, the kernel goes on from the
// map's first key, so the walk can return a key again; it counts each key
// once. A key deleted after it was counted still counts, so under churn the
// count can pass what the map holds at any one time, but never what it held
// during the walk. A walk that keeps starting over is given up after
// mapWalkRounds times max_entries steps, and a count above max_entries is
// refused: both are errors, as is a failed step.
//
// The set of keys seen is as large as the map: this is a count of the whole
// table, read once per scrape.
func measureMapUsage(name string, m *ebpf.Map) (MapUsage, error) {
	info, err := m.Info()
	if err != nil {
		return MapUsage{}, fmt.Errorf("%s info: %w", name, err)
	}
	count, err := countMapKeys(m, int(info.KeySize), uint64(info.MaxEntries))
	if err != nil {
		return MapUsage{}, fmt.Errorf("%s next_key: %w", name, err)
	}
	if name == "sr_policy_lists_map" {
		info.MaxEntries-- // exclude the replacement slot
	}
	return MapUsage{
		Name:       name,
		Entries:    count,
		MaxEntries: info.MaxEntries,
	}, nil
}

// errMapChurn is a count measureMapUsage gave up on (see there).
var errMapChurn = errors.New("concurrent map churn")

// countMapKeys counts the distinct keys a walk of m returns (see
// measureMapUsage).
func countMapKeys(m *ebpf.Map, keySize int, maxEntries uint64) (int, error) {
	cur := make([]byte, keySize)
	next := make([]byte, keySize)
	seen := make(map[string]struct{})
	var prev any
	for steps := uint64(0); ; steps++ {
		err := m.NextKey(prev, next)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return len(seen), nil
		}
		if err != nil {
			return 0, err
		}
		if steps >= mapWalkRounds*maxEntries {
			return 0, fmt.Errorf("%w: the walk started over too often", errMapChurn)
		}
		seen[string(next)] = struct{}{}
		if uint64(len(seen)) > maxEntries {
			return 0, fmt.Errorf("%w: more keys than max_entries (%d)", errMapChurn, maxEntries)
		}
		cur, next = next, cur
		prev = cur
	}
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
