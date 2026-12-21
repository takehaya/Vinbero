package export

import "slices"

// VRFExportSnapshot captures one VRF's current auto-advertise state.
type VRFExportSnapshot struct {
	VRFName  string
	Prefixes int
	AtLimit  bool
}

// UnderlayExportSnapshot captures main-table IPv6 unicast underlay export state.
type UnderlayExportSnapshot struct {
	Enabled  bool
	Prefixes int
	AtLimit  bool
}

// BDExportSnapshot captures one bridge domain's current EVPN export state.
type BDExportSnapshot struct {
	BdID          uint16
	VRFName       string
	RT3Advertised bool
	MACs          int
	AtLimit       bool
}

// ExportStats returns a point-in-time snapshot of L3VPN and underlay
// auto-advertise counts for observability.
func (e *Exporter) ExportStats() ([]VRFExportSnapshot, UnderlayExportSnapshot) {
	if e == nil {
		return nil, UnderlayExportSnapshot{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	vrfs := make([]VRFExportSnapshot, 0, len(e.vrfs))
	for name, st := range e.vrfs {
		vrfs = append(vrfs, VRFExportSnapshot{
			VRFName:  name,
			Prefixes: len(st.advertised),
			AtLimit:  st.atLimit,
		})
	}
	slices.SortFunc(vrfs, func(a, b VRFExportSnapshot) int {
		if a.VRFName < b.VRFName {
			return -1
		}
		if a.VRFName > b.VRFName {
			return 1
		}
		return 0
	})

	var ul UnderlayExportSnapshot
	if e.underlay != nil {
		ul = UnderlayExportSnapshot{
			Enabled:  true,
			Prefixes: len(e.underlay.advertised),
			AtLimit:  e.underlay.atLimit,
		}
	}
	return vrfs, ul
}

// ExportStats returns a point-in-time snapshot of EVPN bridge-domain MAC/RT3
// and Ethernet Segment RT4 advertisement counts for observability.
func (e *EVPNExporter) ExportStats() ([]BDExportSnapshot, int) {
	if e == nil {
		return nil, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	bds := make([]BDExportSnapshot, 0, len(e.bds))
	for bdID, st := range e.bds {
		bds = append(bds, BDExportSnapshot{
			BdID:          bdID,
			VRFName:       st.binding.VRFName,
			RT3Advertised: st.rt3Advertised,
			MACs:          len(st.advertised),
			AtLimit:       st.atLimit,
		})
	}
	slices.SortFunc(bds, func(a, b BDExportSnapshot) int {
		if a.BdID < b.BdID {
			return -1
		}
		if a.BdID > b.BdID {
			return 1
		}
		return 0
	})
	return bds, len(e.es)
}
