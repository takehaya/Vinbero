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

// DFDomains groups once for the entire list, independent of the number of ESes.
func (m *MapOperations) DFDomains() (map[[ESILen]byte][]DomainDF, error) {
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	rows, err := m.bdACs(func(bd uint16) bool { return bd != 0 })
	if err != nil {
		return nil, err
	}
	out := map[[ESILen]byte][]DomainDF{}
	for _, bd := range slices.Sorted(maps.Keys(rows)) {
		plan := planBdLocalEsi(rows[bd])
		for esi, acs := range groupACs(rows[bd]) {
			d := domainDF(acs, esi)
			d.BD = bd
			if plan.overflow != "" {
				d.Fallback = plan.esi
			}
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
