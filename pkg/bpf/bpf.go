package bpf

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/pkg/errors"
	"github.com/takehaya/vinbero/pkg/config"
)

// pinnedControlMaps lists maps that hold user-facing control state. When
// settings.pin_maps is enabled, these get PinByName so their contents
// survive a vinberod restart. Ephemeral maps (stats, slot_stats,
// scratch, tailcall_ctx, PROG_ARRAYs) are intentionally excluded —
// they either reset naturally or hold program FDs that can't live
// across processes.
var pinnedControlMaps = []string{
	"sid_function_map",
	"sid_function_owner_map", // ownership must survive with the dispatch entries
	"sid_aux_map",
	"aux_owner_map", // persistent owner tags paired with sid_aux_map
	"headend_v4_map",
	"headend_v4_owner_map",
	"headend_v6_map",
	"headend_v6_owner_map",
	"headend_l2_map",
	"fdb_map",
	"fdb_owner_map",
	"mup_uplink_v4_map",
	"mup_uplink_v4_owner_map",
	"mup_uplink_v6_map",
	"mup_uplink_v6_owner_map",
	"bd_peer_map",
	"bd_peer_reverse_map",
	"bd_peer_l2_ext_map",
	"bd_peer_owner_map", // RemoveControlPins unpins these maps in list order.
	"dx2v_map",
	"sr_policy_lists_map",
	"sr_policy_map", // headend policy_id refs persist here, so pin it alongside the headend maps
	// headend group_id refs persist in the pinned headend maps, so the group
	// tables pin with them. ecmp_live_map stays unpinned on purpose: a stale
	// pre-restart liveness verdict must not blackhole paths, and a miss fails
	// open until the prober re-registers.
	"ecmp_group_map",
	"ecmp_path_map",
	"ecmp_group_owner_map",
	// ad_cache_map stays unpinned on purpose: it is a dataplane-learned
	// cache that the first forward packet re-seeds, and a stale pre-restart
	// header must not be replayed onto a chain that changed while vinberod
	// was down.
	"service_ingress_map",
}

// pinnedRebuiltMaps are pinned with the control maps but hold what every
// start builds again: the Ethernet Segments from the state file and their
// members from RT4s. A graceful restart keeps them so that the DF the
// earlier run elected and the members it learned stay in force until BGP
// has delivered the RT4s again; any other start empties or rewrites them
// (vinbero.NewVinbero). Because nothing is lost with them, a pin whose
// shape differs from this build is replaced at start
// (DropIncompatibleRebuiltPins) instead of refusing the load, so neither an
// upgrade nor a downgrade fails on them.
var pinnedRebuiltMaps = []string{
	"esi_map",
	"esi_peer_map",
}

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc $BPF_CLANG -cflags $BPF_CFLAGS Bpf ../../src/xdp_prog.c -- -I ../../src -I /usr/include/x86_64-linux-gnu

// maxVerifierLogSize caps internal.bpf.verifier_log_size. The buffer is
// allocated per program and grows on demand, so the cap only stops a large
// configured value from committing that much memory up front. Leaving the
// setting at zero commits nothing: cilium/ebpf sizes the buffer itself.
const maxVerifierLogSize = 64 * 1024 * 1024

type mapCapacityOverride struct {
	setting    string
	capacity   int
	multiplier int
	maps       []string
}

func validateMapCapacity(setting string, capacity, multiplier int) (uint32, error) {
	if capacity == 0 {
		return 0, nil
	}
	if capacity < 0 {
		return 0, fmt.Errorf("settings.entries.%s.capacity must be non-negative, got %d", setting, capacity)
	}
	maxCap := uint64(math.MaxUint32) / uint64(multiplier)
	if uint64(capacity) > maxCap {
		return 0, fmt.Errorf("settings.entries.%s.capacity (%d) exceeds maximum (%d)", setting, capacity, maxCap)
	}
	return uint32(uint64(capacity) * uint64(multiplier)), nil
}

func overrideMapCapacities(spec *ebpf.CollectionSpec, cfg *config.Config) error {
	if cfg == nil {
		cfg = &config.Config{}
	}
	entries := cfg.Setting.Entries
	overrides := []mapCapacityOverride{
		{
			setting:    "sid_function",
			capacity:   entries.SidFunction.Capacity,
			multiplier: 1,
			maps: []string{
				"sid_function_map",
				"sid_function_owner_map",
				"sid_aux_map",
				"aux_owner_map",
				"plugin_endt_vrf_map",
			},
		},
		{
			setting:    "headendv4",
			capacity:   entries.Headendv4.Capacity,
			multiplier: 1,
			maps:       []string{"headend_v4_map", "headend_v4_owner_map"},
		},
		{
			setting:    "headendv6",
			capacity:   entries.Headendv6.Capacity,
			multiplier: 1,
			maps:       []string{"headend_v6_map", "headend_v6_owner_map"},
		},
		{
			setting:    "local_prefix",
			capacity:   entries.LocalPrefix.Capacity,
			multiplier: 1,
			maps:       []string{"local_prefix_v4_map", "local_prefix_v6_map"},
		},
		{
			setting:    "headend_l2",
			capacity:   entries.HeadendL2.Capacity,
			multiplier: 1,
			maps:       []string{"headend_l2_map", "headend_l2_ext_map", "bd_local_esi_map", "bd_es_port_map"},
		},
		{
			setting:    "fdb",
			capacity:   entries.Fdb.Capacity,
			multiplier: 1,
			maps:       []string{"fdb_map", "fdb_owner_map"},
		},
		{
			setting:    "bd_peer",
			capacity:   entries.BdPeer.Capacity,
			multiplier: 1,
			maps: []string{
				"bd_peer_map",
				"bd_peer_owner_map",
				"bd_peer_reverse_map",
				"bd_peer_l2_ext_map",
			},
		},
		{
			setting:    "vlan_table",
			capacity:   entries.VlanTable.Capacity,
			multiplier: 1,
			maps:       []string{"dx2v_map"},
		},
		{
			setting:    "sr_policy",
			capacity:   entries.SrPolicy.Capacity,
			multiplier: 1,
			maps:       []string{"sr_policy_map", "sr_policy_lists_map"},
		},
		{
			setting:    "ecmp_group",
			capacity:   entries.EcmpGroup.Capacity,
			multiplier: 1,
			maps:       []string{"ecmp_group_map", "ecmp_group_owner_map", "ecmp_live_map"},
		},
		{
			setting:    "ecmp_group",
			capacity:   entries.EcmpGroup.Capacity,
			multiplier: EcmpMaxPaths,
			maps:       []string{"ecmp_path_map"},
		},
		{
			setting:    "service_ingress",
			capacity:   entries.ServiceIngress.Capacity,
			multiplier: 1,
			maps:       []string{"service_ingress_map", "ad_cache_map"},
		},
	}
	sizes := make([]uint32, len(overrides))
	for i, ov := range overrides {
		size, err := validateMapCapacity(ov.setting, ov.capacity, ov.multiplier)
		if err != nil {
			return err
		}
		if ov.setting == "sr_policy" && size == math.MaxUint32 {
			return fmt.Errorf("sr_policy capacity needs one additional slot for replacement")
		}
		sizes[i] = size
	}
	for i, ov := range overrides {
		if sizes[i] == 0 {
			continue
		}
		for _, name := range ov.maps {
			if ms, ok := spec.Maps[name]; ok {
				ms.MaxEntries = sizes[i]
			}
		}
	}
	// An old kernel refuses even a replacement in a full trie.
	if ms := spec.Maps["sr_policy_lists_map"]; ms != nil {
		ms.MaxEntries++
	}
	return nil
}

// PinPath is the directory settings.pin_maps pins the control maps under.
func PinPath(cfg *config.Config) string {
	if cfg.Setting.PinMaps.Path == "" {
		return "/sys/fs/bpf/vinbero"
	}
	return cfg.Setting.PinMaps.Path
}

// PinnedStateExists reports whether an earlier run left its control maps
// pinned under PinPath, so a load reuses them and the forwarding state they
// hold survived the restart. Call it before ReadCollection, which pins the
// maps it creates. False when pin_maps is off: then nothing survives.
func PinnedStateExists(cfg *config.Config) bool {
	if cfg == nil || !cfg.Setting.PinMaps.Enabled {
		return false
	}
	_, err := os.Stat(filepath.Join(PinPath(cfg), pinnedControlMaps[0]))
	return err == nil
}

func buildCollectionOptions(spec *ebpf.CollectionSpec, cfg *config.Config) (*ebpf.CollectionOptions, string, error) {
	collOpts := &ebpf.CollectionOptions{}
	if cfg == nil {
		return collOpts, "", nil
	}
	if cfg.InternalConfig.BpfOptions.VerifierLogLevel > 0 {
		logSize := cfg.InternalConfig.BpfOptions.VerifierLogSize
		if logSize > maxVerifierLogSize {
			logSize = maxVerifierLogSize
		}
		collOpts.Programs = ebpf.ProgramOptions{
			LogLevel:     ebpf.LogLevel(cfg.InternalConfig.BpfOptions.VerifierLogLevel),
			LogSizeStart: logSize,
		}
	}
	if !cfg.Setting.PinMaps.Enabled {
		return collOpts, "", nil
	}
	pinPath := PinPath(cfg)
	if err := os.MkdirAll(pinPath, 0o755); err != nil {
		return nil, "", fmt.Errorf("failed to create pin directory %q: %w", pinPath, err)
	}
	for _, name := range slices.Concat(pinnedControlMaps, pinnedRebuiltMaps) {
		if ms, ok := spec.Maps[name]; ok {
			ms.Pinning = ebpf.PinByName
		}
	}
	collOpts.Maps.PinPath = pinPath
	return collOpts, pinPath, nil
}

func ReadCollection(constants map[string]any, cfg *config.Config) (*BpfObjects, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memory limit: %w", err)
	}

	objs := &BpfObjects{}
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("fail to load bpf spec: %w", err)
	}

	for name, value := range constants {
		varSpec, ok := spec.Variables[name]
		if !ok {
			return nil, fmt.Errorf("constant %s not found in spec", name)
		}
		if err := varSpec.Set(value); err != nil {
			return nil, err
		}
	}

	if err := overrideMapCapacities(spec, cfg); err != nil {
		return nil, err
	}

	collOpts, pinPath, err := buildCollectionOptions(spec, cfg)
	if err != nil {
		return nil, err
	}

	err = spec.LoadAndAssign(objs, collOpts)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			fmt.Printf("%+v\n", verr)
		}
		if pinPath != "" && errors.Is(err, ebpf.ErrMapIncompatible) {
			return nil, incompatiblePinError(spec, pinPath, err)
		}
		return nil, fmt.Errorf("fail to load and assign bpf objects: %w", err)
	}

	if err := populateProgArrays(objs); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("fail to populate prog arrays: %w", err)
	}

	return objs, nil
}

// PinRebuildGuide covers link detachment and restoring the lost control state.
const PinRebuildGuide = "docs/design/en/persistence.md#rebuilding-pinned-maps"

// incompatiblePinError explains a load refused because a map pinned under
// pinPath does not match the map this build declares: its type, key size,
// value size, max_entries or flags differ. It names every such map. The
// pins are left in place: their entries cannot be carried over to another
// layout, so starting over is the operator's decision.
func incompatiblePinError(spec *ebpf.CollectionSpec, pinPath string, err error) error {
	var names []string
	for _, name := range pinnedControlMaps {
		ms, ok := spec.Maps[name]
		if !ok {
			continue
		}
		m, lerr := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if lerr != nil {
			continue
		}
		if ms.Compatible(m) != nil {
			names = append(names, name)
		}
		_ = m.Close()
	}
	return fmt.Errorf("pinned maps in %s do not match this build (%s): "+
		"rebuilding pins requires a planned forwarding interruption (see %s): %w",
		pinPath, strings.Join(names, ", "), PinRebuildGuide, err)
}

// endpointBuiltinProgs maps each built-in srv6_local_action to the program
// sid_endpoint_progs holds for it (indexed by the enum value).
func endpointBuiltinProgs(objs *BpfObjects) map[uint32]*ebpf.Program {
	return map[uint32]*ebpf.Program{
		1:  objs.TailcallEndpointEnd,
		2:  objs.TailcallEndpointEndX,
		3:  objs.TailcallEndpointEndT,
		4:  objs.TailcallEndpointEndDx2,
		5:  objs.TailcallEndpointEndDx6,
		6:  objs.TailcallEndpointEndDx4,
		7:  objs.TailcallEndpointEndDt6,
		8:  objs.TailcallEndpointEndDt4,
		9:  objs.TailcallEndpointEndDt46,
		10: objs.TailcallEndpointEndB6,
		11: objs.TailcallEndpointEndB6Encaps,
		17: objs.TailcallEndpointEndDt2,
		18: objs.TailcallEndpointEndM_gtp6D,
		19: objs.TailcallEndpointEndM_gtp6D_di,
		20: objs.TailcallEndpointEndM_gtp6E,
		21: objs.TailcallEndpointEndM_gtp4E,
		14: objs.TailcallEndpointEndAs,
		15: objs.TailcallEndpointEndAm,
		22: objs.TailcallEndpointEndDx2v,
		23: objs.TailcallEndpointEndDt2m,
		24: objs.TailcallEndpointEndAd,
		25: objs.TailcallEndpointEndAn,
		26: objs.TailcallEndpointEndUn,
		27: objs.TailcallEndpointEndUa,
		28: objs.TailcallEndpointEndUt,
		29: objs.TailcallEndpointEndReplace,
		30: objs.TailcallEndpointEndX_replace,
	}
}

// HasEndpointBuiltinProgram reports whether a built-in action has a program
// in sid_endpoint_progs. A SID of any other built-in value tail-calls an
// empty slot, and its packets are not processed: dropped when the kernel
// would forward them, handed to the kernel otherwise (slot_empty_verdict).
func HasEndpointBuiltinProgram(action uint32) bool {
	_, ok := endpointBuiltinProgs(&BpfObjects{})[action]
	return ok
}

// populateProgArrays registers all tail call target programs into their
// respective PROG_ARRAY maps. Each index corresponds to the srv6_local_action
// or srv6_headend_behavior enum value.
func populateProgArrays(objs *BpfObjects) error {
	for idx, prog := range endpointBuiltinProgs(objs) {
		if err := objs.SidEndpointProgs.Update(idx, prog, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("sid_endpoint_progs[%d]: %w", idx, err)
		}
	}

	// Headend PROG_ARRAYs (indexed by srv6_headend_behavior enum). The
	// table is headend_mode.go's, which the API checks modes against.
	targets := headendBuiltinTargets(objs)
	for _, pa := range []struct {
		mapType string
		name    string
		m       *ebpf.Map
	}{
		{MapTypeHeadendV4, MapNameHeadendV4Progs, objs.HeadendV4Progs},
		{MapTypeHeadendV6, MapNameHeadendV6Progs, objs.HeadendV6Progs},
		{MapTypeHeadendL2, MapNameHeadendL2Progs, objs.HeadendL2Progs},
	} {
		for idx, prog := range targets[pa.mapType] {
			if err := pa.m.Update(idx, prog, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("%s[%d]: %w", pa.name, idx, err)
			}
		}
	}

	// Service-return PROG_ARRAY (indexed by SVC_RET_*). Behaviors without
	// an entry here (End.AD / End.AM until they land) fail closed in
	// try_service_return.
	serviceReturnProgs := map[uint32]*ebpf.Program{
		SvcRetAS: objs.TailcallServiceReturnAs,
		SvcRetAD: objs.TailcallServiceReturnAd,
		SvcRetAM: objs.TailcallServiceReturnAm,
	}
	for idx, prog := range serviceReturnProgs {
		if err := objs.ServiceReturnProgs.Update(idx, prog, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("service_return_progs[%d]: %w", idx, err)
		}
	}

	return nil
}
