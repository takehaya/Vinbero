package bpf

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
)

// The bounds of one BD's port table (src/l2vpn/es_filter.h).
const (
	bdEsMaxPorts  = 32
	bdEsMaxESIs   = 8
	bdEsPortPlain = 0xff
	// bdLocalEsiMixed is BD_LOCAL_ESI_MIXED of bd_local_esi_val.flags.
	bdLocalEsiMixed = 0x01
)

// bdAC is one AC of a BD and the ESI of its segment (zero: none).
type bdAC struct {
	key HeadendL2Key
	esi [ESILen]byte
}

// bdLocalEsi is what deriveBdLocalEsi writes for one BD: the ESI of its AC
// with the lowest key among those on a segment, and, when other ACs share
// the BD, its ports by segment. ok is false for a BD with no AC on a
// segment; table is nil when the BD's ports are all on esi, or when the
// per-port filter cannot take them (overflow, the reason), which leaves the
// verdict of esi for the whole BD.
type bdLocalEsi struct {
	ok       bool
	esi      [ESILen]byte
	table    *BpfBdEsPorts
	overflow string
}

// planBdLocalEsi derives a BD's bdLocalEsi from its ACs.
//
// A port is a device: a flood copy leaves a device as the frame arrived,
// with the tag the sending AC gave it. That is the frame the bridge sends
// only when every AC of the BD has the same VLAN ID (docs/design/ja/
// bum_mode.md), so a BD whose ACs differ in it keeps one verdict. With one
// VLAN ID, each AC is a device of its own.
func planBdLocalEsi(acs []bdAC) bdLocalEsi {
	var zero [ESILen]byte
	slices.SortFunc(acs, func(a, b bdAC) int {
		return cmp.Or(cmp.Compare(a.key.Ifindex, b.key.Ifindex), cmp.Compare(a.key.VlanId, b.key.VlanId))
	})
	var out bdLocalEsi
	i := slices.IndexFunc(acs, func(ac bdAC) bool { return ac.esi != zero })
	if i < 0 {
		return out
	}
	out.ok, out.esi = true, acs[i].esi
	if !slices.ContainsFunc(acs, func(ac bdAC) bool { return ac.esi != out.esi }) {
		return out
	}
	if slices.ContainsFunc(acs, func(ac bdAC) bool { return ac.key.VlanId != acs[0].key.VlanId }) {
		out.overflow = "ACs with different VLAN IDs"
		return out
	}
	out.table, out.overflow = buildBdEsTable(acs)
	return out
}

// buildBdEsTable is the port table of acs, one AC per device, or why they
// do not fit in one.
func buildBdEsTable(acs []bdAC) (*BpfBdEsPorts, string) {
	if len(acs) > bdEsMaxPorts {
		return nil, fmt.Sprintf("%d devices, at most %d", len(acs), bdEsMaxPorts)
	}
	var zero [ESILen]byte
	t := &BpfBdEsPorts{Nports: uint8(len(acs))}
	for i, p := range acs {
		t.Port[i].Ifindex = p.key.Ifindex
		t.Port[i].Es = bdEsPortPlain
		if p.esi == zero {
			t.Nplain++
			continue
		}
		es := bdEsIndex(t, p.esi)
		if es < 0 {
			return nil, fmt.Sprintf("more than %d Ethernet Segments", bdEsMaxESIs)
		}
		t.Port[i].Es = uint8(es)
	}
	return t, ""
}

// bdEsIndex is the index of esi in t's segments, added when new; -1 when t
// has no room for it.
func bdEsIndex(t *BpfBdEsPorts, esi [ESILen]byte) int {
	for j := range int(t.Nesis) {
		if t.Esi[j].Esi == esi {
			return j
		}
	}
	if int(t.Nesis) == bdEsMaxESIs {
		return -1
	}
	t.Esi[t.Nesis].Esi = esi
	t.Nesis++
	return int(t.Nesis) - 1
}

// deriveBdLocalEsi writes bd_local_esi_map[bd] and bd_es_port_map[bd] from
// the BD's ACs (planBdLocalEsi), or removes them when none is on a segment.
// It is the one rule for every change, so a plain AC created or removed
// flips the result only between one verdict for the BD and one per port.
// The table goes in before the entry that points the data plane at it, and
// out after. The caller holds headendL2Lifecycle.
func (m *MapOperations) deriveBdLocalEsi(bd uint16) error {
	var (
		key   HeadendL2Key
		entry HeadendEntry
		acs   []bdAC
	)
	iter := m.objs.HeadendL2Map.Iterate()
	for iter.Next(&key, &entry) {
		if entry.BdId != bd {
			continue
		}
		ac := bdAC{key: key}
		var ext BpfHeadendL2ExtVal
		switch err := m.objs.HeadendL2ExtMap.Lookup(&key, &ext); {
		case err == nil:
			ac.esi = ext.Esi
		case !errors.Is(err, ebpf.ErrKeyNotExist):
			return fmt.Errorf("read headend_l2 ESI ext for bd %d: %w", bd, err)
		}
		acs = append(acs, ac)
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("scan headend_l2 for bd %d: %w", bd, err)
	}
	plan := planBdLocalEsi(acs)
	bdKey := uint32(bd)
	if !plan.ok {
		return errors.Join(deleteMapKey(m.objs.BdLocalEsiMap, &bdKey), m.deleteBdEsPorts(bdKey))
	}
	if plan.overflow != "" {
		m.sidLog().Warn("bridge domain mixes ports of an Ethernet Segment with other ports the per-port filter cannot take; "+
			"split horizon and DF follow the first segment for every port",
			zap.Uint16("bd_id", bd), zap.String("reason", plan.overflow))
	}
	val := BpfBdLocalEsiVal{Esi: plan.esi}
	if plan.table != nil {
		if err := m.objs.BdEsPortMap.Put(&bdKey, plan.table); err != nil {
			// Without the table the BD keeps one verdict for all of its
			// ports; the derivation is retried.
			_ = m.objs.BdLocalEsiMap.Put(&bdKey, &val)
			return fmt.Errorf("failed to put bd_es_port entry: %w", err)
		}
		val.Flags = bdLocalEsiMixed
	}
	if err := m.objs.BdLocalEsiMap.Put(&bdKey, &val); err != nil {
		return fmt.Errorf("failed to put bd_local_esi entry: %w", err)
	}
	if plan.table == nil {
		return m.deleteBdEsPorts(bdKey)
	}
	return nil
}

func (m *MapOperations) deleteBdEsPorts(bdKey uint32) error {
	if err := deleteMapKey(m.objs.BdEsPortMap, &bdKey); err != nil {
		return fmt.Errorf("failed to delete bd_es_port entry: %w", err)
	}
	return nil
}

// EsiCircuit is an L2 headend circuit on an Ethernet Segment.
type EsiCircuit struct {
	Ifindex uint32
	VlanID  uint16
	BdID    uint16
}

// HeadendL2OnEsi returns the L2 headend circuits whose ESI is esi. It walks
// headend_l2_ext_map, which holds only the circuits on a segment (at most
// 1024), and is meant for operator calls such as es delete.
func (m *MapOperations) HeadendL2OnEsi(esi [ESILen]byte) ([]EsiCircuit, error) {
	var (
		key HeadendL2Key
		ext BpfHeadendL2ExtVal
		out []EsiCircuit
	)
	iter := m.objs.HeadendL2ExtMap.Iterate()
	for iter.Next(&key, &ext) {
		if ext.Esi != esi {
			continue
		}
		c := EsiCircuit{Ifindex: key.Ifindex, VlanID: key.VlanId}
		var entry HeadendEntry
		k := key
		if err := m.objs.HeadendL2Map.Lookup(&k, &entry); err == nil {
			c.BdID = entry.BdId
		} else if !errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, fmt.Errorf("read headend_l2 entry of ifindex %d vlan %d: %w", key.Ifindex, key.VlanId, err)
		}
		out = append(out, c)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan headend_l2 ESIs: %w", err)
	}
	return out, nil
}
