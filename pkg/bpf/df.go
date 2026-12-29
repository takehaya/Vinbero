package bpf

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
)

// DFRFC7432 occupies a former padding byte. Old pinned entries use zero.
const DFRFC7432 = 1

// IsDF reports the RFC 7432 verdict, matching esi_rfc_df.
func (e *EsiEntry) IsDF(v uint32) bool {
	return e.IsLocalAttached() && e.DfMode == DFRFC7432 && e.DfReady == 1 && v != 0 && e.DfCount > 0 && e.DfCount <= 33 && v%uint32(e.DfCount) == uint32(e.DfRank)
}

// DomainDF gives the election number for one (ESI, BD). Zero is unusable.
type DomainDF struct {
	BD       uint16
	ID       uint32
	Explicit bool
	Fallback [ESILen]byte
	LocalDF  bool
}

func domainDF(acs []bdAC, esi [ESILen]byte) DomainDF {
	var d DomainDF
	for _, ac := range acs {
		if ac.esi != esi {
			continue
		}
		v := ac.id
		explicit := v != 0
		if !explicit {
			v = uint32(ac.key.VlanId)
			if v == 0 || v >= 4095 {
				return DomainDF{}
			}
		}
		if v == ^uint32(0) || (d.ID != 0 && (d.Explicit != explicit || (explicit && v != d.ID))) {
			return DomainDF{}
		}
		if d.ID == 0 || v < d.ID {
			d.ID, d.Explicit = v, explicit
		}
	}
	return d
}

// WriteDFRank replaces the whole value in one operation. A deleted ESI
// must never be recreated by a late election.
func (m *MapOperations) WriteDFRank(esi [ESILen]byte, entry *EsiEntry) error {
	return m.objs.EsiMap.Update(&EsiKey{Esi: esi}, entry, ebpf.UpdateExist)
}

func groupACs(acs []bdAC) map[[ESILen]byte][]bdAC {
	out := map[[ESILen]byte][]bdAC{}
	for _, ac := range acs {
		if ac.esi != [ESILen]byte{} {
			out[ac.esi] = append(out[ac.esi], ac)
		}
	}
	return out
}

// forwardsBUM mirrors the DF part of es_rx_verdict, including an absent
// or legacy first segment on a BD that cannot use per-port verdicts.
func (e *EsiEntry) forwardsBUM(v uint32) bool {
	if e == nil || !e.IsLocalAttached() {
		return true
	}
	if e.DfMode == 0 {
		return e.DfPeSrcAddr == [IPv6AddrLen]byte{} || e.DfPeSrcAddr == e.LocalPeSrcAddr
	}
	return e.IsDF(v)
}

// DFDomains groups once for the entire list, independent of the number of ESes.
func (m *MapOperations) DFDomains(entries map[[ESILen]byte]*EsiEntry) (map[[ESILen]byte][]DomainDF, error) {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	rows, err := m.bdACs(func(bd uint16) bool { return bd != 0 })
	if err != nil {
		return nil, err
	}
	out := map[[ESILen]byte][]DomainDF{}
	for _, bd := range slices.Sorted(maps.Keys(rows)) {
		plan := planBdLocalEsi(rows[bd])
		groups := groupACs(rows[bd])
		var fallback DomainDF
		if plan.overflow != "" {
			fallback = domainDF(groups[plan.esi], plan.esi)
			fallback.Fallback = plan.esi
			fallback.LocalDF = entries[plan.esi].forwardsBUM(fallback.ID)
		}
		for esi, acs := range groups {
			d := fallback
			if plan.overflow == "" {
				d = domainDF(acs, esi)
				d.LocalDF = entries[esi].forwardsBUM(d.ID)
			}
			d.BD = bd
			out[esi] = append(out[esi], d)
		}
	}
	return out, nil
}

func checkDomainDF(bd uint16, esi [ESILen]byte, acs []bdAC) error {
	if domainDF(acs, esi).ID != 0 {
		return nil
	}
	var errs []error
	for _, ac := range acs {
		if ac.esi == esi {
			errs = append(errs, fmt.Errorf("BD %d ifindex %d VLAN %d: set the same --df-id on every circuit of this segment and BD, or use automatic selection on tagged circuits only", bd, ac.key.Ifindex, ac.key.VlanId))
		}
	}
	return errors.Join(errs...)
}

// CheckSegmentDF checks all existing circuits before a switch to RFC mode.
func (m *MapOperations) CheckSegmentDF(esi [ESILen]byte) error {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	rows, err := m.bdACs(func(bd uint16) bool { return bd != 0 })
	if err != nil {
		return err
	}
	var errs []error
	for _, bd := range slices.Sorted(maps.Keys(rows)) {
		errs = append(errs, checkDomainDF(bd, esi, rows[bd]))
	}
	return errors.Join(errs...)
}

// CheckCircuitDF checks the proposed replacement, excluding its old value.
func (m *MapOperations) CheckCircuitDF(key HeadendL2Key, bd uint16, esi [ESILen]byte, id uint32) error {
	if id == ^uint32(0) || (id != 0 && (bd == 0 || esi == [ESILen]byte{})) {
		return fmt.Errorf("ifindex %d VLAN %d: --df-id needs an ESI, a BD and an ID from 1 to 4294967294", key.Ifindex, key.VlanId)
	}
	if bd == 0 || esi == [ESILen]byte{} {
		return nil
	}
	e, err := m.GetEsi(esi)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil || e.DfMode != DFRFC7432 {
		return err
	}
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	rows, err := m.bdACs(func(b uint16) bool { return b == bd })
	if err != nil {
		return err
	}
	acs := slices.DeleteFunc(rows[bd], func(ac bdAC) bool { return ac.key == key })
	return checkDomainDF(bd, esi, append(acs, bdAC{key: key, esi: esi, id: id}))
}

// AutoESIRoutes uses the first reserved byte, preserving the 40-byte pinned
// layout. Older entries have zero here. DF updates preserve both bytes.
func (e *EsiEntry) AutoESIRoutes() bool { return e.Pad[0] == 1 }

func (e *EsiEntry) SetAutoESIRoutes(on bool) {
	e.Pad[0] = 0
	if on {
		e.Pad[0] = 1
	}
}
