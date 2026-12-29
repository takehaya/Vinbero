package bpf

import "github.com/cilium/ebpf"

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
