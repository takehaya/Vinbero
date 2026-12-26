package export

import (
	"fmt"
	"net/netip"
	"slices"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// L3IRBExportInfo holds the L3 VRF service SIDs and export route targets
// required by EVPNExporter to originate Dual-TLV RT2 host routes for Symmetric
// EVPN IRB.
type L3IRBExportInfo struct {
	V4SID       netip.Addr
	V6SID       netip.Addr
	DT46SID     netip.Addr
	Structure   bgp.SIDStructure
	legacy      [3]netip.Addr // SIDs still installed as /128 under a REPLACE locator
	LocBehavior locator.Behavior
	L3ExportRTs []string
	Ready       bool
}

// resolveIRBL3ExportRTs returns the L3 VRF's export route targets for IRB
// Dual-TLV RT2: those IRBHostRouteRTs gives for an IPv4 and an IPv6 host,
// deduplicated. That is the FamilyEVPN export RTs if declared, else the union
// of the FamilyVPNv4 and FamilyVPNv6 export RTs; the receiving PE imports the
// host routes by the same rule (vrfbgp.Manager.ImportTargetsForEVPNL3).
func resolveIRBL3ExportRTs(b vrfbgp.Binding) []string {
	b = b.Normalize()
	var out []string
	for _, fam := range []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6} {
		for _, rt := range b.IRBHostRouteRTs(vrfbgp.DirectionExport, fam) {
			if !slices.Contains(out, rt) {
				out = append(out, rt)
			}
		}
	}
	return out
}

// EnsureIRBL3SIDs ensures End.DT4 and End.DT6 service SIDs exist for l3VRFName
// and returns the L3 export info needed for Dual-TLV RT2 origination.
//
// If l3VRFName has no BGP binding or no L3 export RTs, it returns
// L3IRBExportInfo{Ready: false}, nil so the bridge domain falls back to L2-only
// RT2. If l3VRFName is already enabled in e.vrfs, its existing SIDs are reused.
// Otherwise (an IRB-only tenant L3 VRF with empty Redistribute), the VRF device
// is resolved and End.DT4/End.DT6 SIDs are minted and installed with
// st.irbOnly = true (without registering RouteWatcher).
//
// Callers MUST invoke this OUTSIDE EVPNExporter.mu so EVPNExporter.mu and
// Exporter.mu never nest.
func (e *Exporter) EnsureIRBL3SIDs(l3VRFName, fallbackLocator string) (L3IRBExportInfo, error) {
	if e == nil || l3VRFName == "" {
		return L3IRBExportInfo{}, nil
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.stopped {
		return L3IRBExportInfo{}, fmt.Errorf("exporter is shutting down")
	}

	b, ok := e.vrfBindings.Get(l3VRFName)
	if !ok {
		return L3IRBExportInfo{}, nil
	}
	b = b.Normalize()
	l3RTs := resolveIRBL3ExportRTs(b)
	if len(l3RTs) == 0 || b.EndpointBehavior != 0 {
		return L3IRBExportInfo{}, nil
	}
	explicitLoc := b.DefaultLocator
	prevLoc := e.irbOnlyLocator(l3VRFName)
	if info, reused, err := e.reuseExistingIRBL3SIDsLocked(l3VRFName, b, explicitLoc, l3RTs); err != nil || reused {
		return info, err
	}
	// Without default_locator, the locator the IRB-only SIDs had (still
	// registered, when they are made again because it moved or the device
	// changed) and then the locator of the saved SIDs come first, so the
	// SIDs do not change with the bridge domain that is synced first.
	locName := explicitLoc
	if _, ok := e.locators.Get(prevLoc); locName == "" && ok {
		locName = prevLoc
	}
	if locName == "" {
		locName = e.records.SavedL3Locator(e.locators, l3VRFName)
	}
	if locName == "" {
		locName = fallbackLocator
	}
	if locName == "" {
		return L3IRBExportInfo{}, fmt.Errorf("vrf %q: default_locator is required for IRB L3 SIDs", l3VRFName)
	}
	return e.mintIRBL3SIDsLocked(l3VRFName, b, locName, l3RTs)
}

func (e *Exporter) reuseExistingIRBL3SIDsLocked(
	l3VRFName string,
	b vrfbgp.Binding,
	explicitLoc string,
	l3RTs []string,
) (L3IRBExportInfo, bool, error) {
	e.mu.Lock()
	st, exists := e.vrfs[l3VRFName]
	if !exists {
		e.mu.Unlock()
		return L3IRBExportInfo{}, false, nil
	}
	if !st.irbOnly {
		info := e.buildL3IRBInfoLocked(st, l3RTs)
		st.irbUsed = st.irbUsed || info.Ready
		e.mu.Unlock()
		return info, true, nil
	}
	curLoc, curIfindex, curTable, curVRFID := st.binding.DefaultLocator, st.ifindex, st.table, st.binding.VRFID
	curUseDT46 := st.binding.EVPNRT5.UseDT46
	sidsCurrent := e.l3SIDsCurrentLocked(st, curLoc)
	// The records of SIDs outside the locator as it is now name nothing
	// the next mint can reuse, and would point SavedL3Locator elsewhere.
	policy := keepPersistedRecords
	if e.l3LocatorMovedLocked(st, curLoc) {
		policy = dropPersistedRecords
	}
	e.mu.Unlock()

	// When the L3 VRF binding omits default_locator, keep the existing irbOnly
	// locator (as long as its SIDs are still its own) instead of thrashing
	// between EVIs that declare different default locators.
	locMatches := sidsCurrent && (explicitLoc == "" || curLoc == explicitLoc)
	ifindex, table, err := e.resolver.Resolve(l3VRFName)
	if err == nil && locMatches && curIfindex == ifindex && curTable == table &&
		curVRFID == b.VRFID && curUseDT46 == b.EVPNRT5.UseDT46 {
		e.mu.Lock()
		if cur, still := e.vrfs[l3VRFName]; still {
			updated := b
			updated.DefaultLocator = curLoc
			cur.binding = updated
			info := e.buildL3IRBInfoLocked(cur, l3RTs)
			e.mu.Unlock()
			return info, true, nil
		}
		e.mu.Unlock()
	}
	e.disableVRF(l3VRFName, policy)
	return L3IRBExportInfo{}, false, nil
}

func (e *Exporter) mintIRBL3SIDsLocked(
	l3VRFName string,
	b vrfbgp.Binding,
	locName string,
	l3RTs []string,
) (L3IRBExportInfo, error) {
	ifindex, table, err := e.resolver.Resolve(l3VRFName)
	if err != nil {
		return L3IRBExportInfo{}, fmt.Errorf("resolve vrf %q: %w", l3VRFName, err)
	}
	if table == unix.RT_TABLE_MAIN || table == unix.RT_TABLE_LOCAL || table == unix.RT_TABLE_DEFAULT {
		return L3IRBExportInfo{}, fmt.Errorf("vrf %q: routing table %d is reserved", l3VRFName, table)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if st, exists := e.vrfs[l3VRFName]; exists {
		return e.buildL3IRBInfoLocked(st, l3RTs), nil
	}

	var source sidSource
	if loc, ok := e.locators.Get(locName); ok {
		source = sourceOf(loc)
	}
	ref := bindingVRF(b)
	v4SID, err := e.installEndpointSID(ref, locName, ifindex, endpointActionDT4)
	if err != nil {
		return L3IRBExportInfo{}, fmt.Errorf("vrf %q: install IRB End.DT4 SID: %w", l3VRFName, err)
	}
	v6SID, err := e.installEndpointSID(ref, locName, ifindex, endpointActionDT6)
	if err != nil {
		e.removeEndpointSID(v4SID, keepPersistedRecords)
		return L3IRBExportInfo{}, fmt.Errorf("vrf %q: install IRB End.DT6 SID: %w", l3VRFName, err)
	}
	var dt46SID netip.Addr
	if b.EVPNRT5.UseDT46 {
		dt46SID, err = e.installEndpointSID(ref, locName, ifindex, endpointActionDT46)
		if err != nil {
			e.removeEndpointSID(v6SID, keepPersistedRecords)
			e.removeEndpointSID(v4SID, keepPersistedRecords)
			return L3IRBExportInfo{}, fmt.Errorf("vrf %q: install IRB End.DT46 SID: %w", l3VRFName, err)
		}
	}

	storedBinding := b
	storedBinding.DefaultLocator = locName
	st := &vrfState{
		source:       source,
		binding:      storedBinding,
		table:        table,
		ifindex:      ifindex,
		v4SID:        v4SID,
		v6SID:        v6SID,
		dt46SID:      dt46SID,
		prefixExport: newPrefixExport(),
		prefixRefs:   make(map[string]int),
		irbOnly:      true,
	}
	e.vrfs[l3VRFName] = st
	e.logger.Info("VRF enabled for IRB-only L3 service SIDs",
		zap.String("vrf", l3VRFName), zap.Uint32("table", table),
		zap.String("dt4_sid", v4SID.String()), zap.String("dt6_sid", v6SID.String()))
	return e.buildL3IRBInfoLocked(st, l3RTs), nil
}

// ReleaseIRBL3SIDs tears down an IRB-only L3 VRF's End.DT4/End.DT6 SIDs once
// no bridge domain references it via IRB. A redistributed VRF keeps its
// SIDs and only stops counting as used by IRB.
func (e *Exporter) ReleaseIRBL3SIDs(l3VRFName string) {
	if e == nil || l3VRFName == "" {
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	st, ok := e.vrfs[l3VRFName]
	irbOnly := ok && st.irbOnly
	if ok {
		st.irbUsed = false
	}
	e.mu.Unlock()
	if irbOnly {
		e.disableVRF(l3VRFName, dropPersistedRecords)
	}
}

func (e *Exporter) buildL3IRBInfoLocked(st *vrfState, l3RTs []string) L3IRBExportInfo {
	if st == nil || st.claimed != nil {
		return L3IRBExportInfo{}
	}
	var structure bgp.SIDStructure
	var locBehavior locator.Behavior
	if src, ok := e.l3SourceOf(st); ok {
		structure, locBehavior = src.structure, src.behavior
	}
	var legacy [3]netip.Addr
	if structure.ArgumentLen != 0 {
		for i, sid := range [...]netip.Addr{st.v4SID, st.v6SID, st.dt46SID} {
			if sid.IsValid() && e.keys.structure(sid, structure).ArgumentLen == 0 {
				legacy[i] = sid
			}
		}
	}
	ready := len(l3RTs) > 0 && (st.v4SID.IsValid() || st.v6SID.IsValid() || st.dt46SID.IsValid())
	return L3IRBExportInfo{
		V4SID:       st.v4SID,
		V6SID:       st.v6SID,
		DT46SID:     st.dt46SID,
		Structure:   structure,
		legacy:      legacy,
		LocBehavior: locBehavior,
		L3ExportRTs: slices.Clone(l3RTs),
		Ready:       ready,
	}
}

// keepIRBOnlyOnEmptyRedistribute preserves an irbOnly VRF's minted End.DT4/DT6
// SIDs when AddVRF is called with empty Redistribute (e.g. RT update on an
// IRB-only L3 VRF). Caller holds e.opMu.
func (e *Exporter) keepIRBOnlyOnEmptyRedistribute(b vrfbgp.Binding) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.vrfs[b.VRFName]
	if !ok || !st.irbOnly || b.EndpointBehavior != 0 || b.VRFID != st.binding.VRFID || b.EVPNRT5.UseDT46 != st.binding.EVPNRT5.UseDT46 {
		return false
	}
	if b.DefaultLocator != "" && b.DefaultLocator != st.binding.DefaultLocator {
		return false
	}
	// SIDs a moved locator no longer holds are kept here too: the IRB sync
	// that follows the bind mints them again from that locator.
	if len(resolveIRBL3ExportRTs(b)) == 0 {
		return false
	}
	updated := b
	if updated.DefaultLocator == "" {
		updated.DefaultLocator = st.binding.DefaultLocator
	}
	st.binding = updated
	return true
}

// tryPromoteIRBOnly promotes an irbOnly vrfState in place when Redistribute
// becomes non-empty, reusing its already-minted End.DT4/End.DT6 SIDs without
// double-minting or flapping sid_function_map. Caller holds e.opMu.
func (e *Exporter) tryPromoteIRBOnly(b vrfbgp.Binding) (bool, error) {
	e.mu.Lock()
	st, ok := e.vrfs[b.VRFName]
	if !ok || !st.irbOnly {
		e.mu.Unlock()
		return false, nil
	}
	if b.EndpointBehavior != 0 || b.DefaultLocator != st.binding.DefaultLocator || b.VRFID != st.binding.VRFID ||
		!e.l3SIDsCurrentLocked(st, b.DefaultLocator) {
		e.mu.Unlock()
		return false, nil
	}
	prevIfindex, prevTable := st.ifindex, st.table
	e.mu.Unlock()

	if b.RD == "" {
		return false, fmt.Errorf("vrf %q: rd is required for auto advertise", b.VRFName)
	}
	ifindex, table, err := e.resolver.Resolve(b.VRFName)
	if err != nil {
		return false, fmt.Errorf("resolve vrf %q: %w", b.VRFName, err)
	}
	if ifindex != prevIfindex || table != prevTable {
		return false, nil
	}

	prevBinding, mintedDT46, obsoleteDT46, err := e.promoteIRBStateLocked(b, table)
	if err != nil {
		return false, err
	}
	err = e.watcher.RegisterTable(table, b.Redistribute)
	if err == nil {
		if err = e.watcher.SyncTable(table); err != nil {
			e.watcher.UnregisterTable(table)
		}
	}
	if err != nil {
		e.rollbackPromoteIRBLocked(b.VRFName, table, prevBinding, mintedDT46)
		return false, err
	}
	if obsoleteDT46.IsValid() {
		e.mu.Lock()
		if cur, still := e.vrfs[b.VRFName]; still && cur.dt46SID == obsoleteDT46 {
			e.removeEndpointSID(obsoleteDT46, dropPersistedRecords)
			cur.dt46SID = netip.Addr{}
		}
		e.mu.Unlock()
	}
	e.logger.Info("promoted IRB-only VRF to full auto advertise without re-minting SIDs",
		zap.String("vrf", b.VRFName), zap.Uint32("table", table))
	return true, nil
}

func (e *Exporter) rollbackPromoteIRBLocked(vrfName string, table uint32, prevBinding vrfbgp.Binding, mintedDT46 netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cur, still := e.vrfs[vrfName]; still {
		if mintedDT46.IsValid() && cur.dt46SID == mintedDT46 {
			e.removeEndpointSID(mintedDT46, keepPersistedRecords)
			cur.dt46SID = netip.Addr{}
		}
		cur.irbOnly = true
		cur.irbUsed = false
		cur.binding = prevBinding
		delete(e.byTable, table)
	}
}

func (e *Exporter) promoteIRBStateLocked(b vrfbgp.Binding, table uint32) (prevBinding vrfbgp.Binding, mintedDT46, obsoleteDT46 netip.Addr, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.vrfs[b.VRFName]
	if !ok || !st.irbOnly {
		return vrfbgp.Binding{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("vrf %q: IRB-only state disappeared during promotion", b.VRFName)
	}
	if existing, dup := e.byTable[table]; dup {
		return vrfbgp.Binding{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("vrf %q: routing table %d is already exported by vrf %q",
			b.VRFName, table, existing.binding.VRFName)
	}
	if other, conflict := e.claimedRDConflictLocked(b); conflict {
		return vrfbgp.Binding{}, netip.Addr{}, netip.Addr{}, claimedRDConflictError(b, other)
	}
	if b.EVPNRT5.Enabled && b.EVPNRT5.UseDT46 && !st.dt46SID.IsValid() {
		dt46SID, err := e.installEndpointSID(bindingVRF(b), b.DefaultLocator, st.ifindex, endpointActionDT46)
		if err != nil {
			return vrfbgp.Binding{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("vrf %q: install End.DT46 SID: %w", b.VRFName, err)
		}
		st.dt46SID = dt46SID
		mintedDT46 = dt46SID
	} else if (!b.EVPNRT5.Enabled || !b.EVPNRT5.UseDT46) && st.dt46SID.IsValid() {
		// Defer removing the existing End.DT46 SID until RegisterTable and
		// SyncTable succeed so a rollback leaves EVPNExporter's live DT46 SID
		// intact in sid_function_map.
		obsoleteDT46 = st.dt46SID
	}
	prevBinding = st.binding
	st.binding = b
	st.irbOnly = false
	st.irbUsed = true
	if b.EVPNRT5.Enabled && st.evpnRT5Advertised == nil {
		st.evpnRT5Advertised = make(map[bgp.EVPNIPPrefixKey]struct{})
		st.evpnRT5Refused = make(map[netip.Prefix]struct{})
	}
	e.byTable[table] = st
	return prevBinding, mintedDT46, obsoleteDT46, nil
}

// irbUsedBy reports whether the symmetric IRB of a bridge domain uses the
// SIDs of the VRF vrfName advertises.
func (e *Exporter) irbUsedBy(vrfName string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.vrfs[vrfName]
	return ok && !st.irbOnly && st.irbUsed
}

// demoteToIRBOnly takes b, a binding without redistribute, for a VRF that
// advertises and whose SIDs the symmetric IRB of a bridge domain uses: the
// VRF's VPN and EVPN RT5 routes are withdrawn and its table is no longer
// watched, and it stays an IRB-only VRF with the same End.DT4 / End.DT6
// SIDs and records, which the MAC+IP RT2s go on naming. As an IRB-only VRF
// it holds an End.DT46 SID exactly when b uses one. It returns false, and
// changes nothing, when b cannot keep the SIDs (another VRF object,
// locator or device, a plugin's endpoint behavior, no L3 export RT, SIDs
// its locator no longer counts); AddVRF then disables the VRF, and the IRB
// sync that follows the bind mints new ones. Caller holds e.opMu.
func (e *Exporter) demoteToIRBOnly(b vrfbgp.Binding) bool {
	ifindex, table, err := e.resolver.Resolve(b.VRFName)
	if err != nil {
		return false
	}
	e.mu.Lock()
	st, ok := e.vrfs[b.VRFName]
	if !ok || !e.demotableLocked(st, b, ifindex, table) || !e.fitDT46Locked(st, b) {
		e.mu.Unlock()
		return false
	}
	e.withdrawVRFLocked(b.VRFName, st)
	updated := b
	if updated.DefaultLocator == "" {
		updated.DefaultLocator = st.binding.DefaultLocator
	}
	st.binding = updated
	st.irbOnly = true
	st.irbUsed = false
	st.prefixExport = newPrefixExport()
	st.prefixRefs = make(map[string]int)
	st.evpnRT5Advertised = nil
	delete(e.byTable, st.table)
	e.mu.Unlock()
	e.watcher.UnregisterTable(table)
	e.logger.Info("VRF no longer redistributes; its service SIDs stay for IRB",
		zap.String("vrf", b.VRFName), zap.Uint32("table", table))
	return true
}

// demotableLocked reports whether st, a VRF that advertises, can become
// IRB-only under b with its SIDs. The caller holds e.mu.
func (e *Exporter) demotableLocked(st *vrfState, b vrfbgp.Binding, ifindex, table uint32) bool {
	return !st.irbOnly && st.irbUsed && st.claimed == nil && b.EndpointBehavior == 0 &&
		b.VRFID == st.binding.VRFID && st.ifindex == ifindex && st.table == table &&
		(b.DefaultLocator == "" || b.DefaultLocator == st.binding.DefaultLocator) &&
		len(resolveIRBL3ExportRTs(b)) > 0 &&
		e.l3SIDsCurrentLocked(st, st.binding.DefaultLocator)
}

// fitDT46Locked gives st the End.DT46 SID of an IRB-only VRF under b: one
// when b uses End.DT46, none when it does not. It returns false when the
// SID cannot be installed. The caller holds e.mu.
func (e *Exporter) fitDT46Locked(st *vrfState, b vrfbgp.Binding) bool {
	switch {
	case b.EVPNRT5.UseDT46 && !st.dt46SID.IsValid():
		sid, err := e.installEndpointSID(bindingVRF(b), st.binding.DefaultLocator, st.ifindex, endpointActionDT46)
		if err != nil {
			e.logger.Warn("install the End.DT46 SID of an IRB-only VRF; its SIDs are made again",
				zap.String("vrf", b.VRFName), zap.Error(err))
			return false
		}
		st.dt46SID = sid
	case !b.EVPNRT5.UseDT46 && st.dt46SID.IsValid():
		e.removeEndpointSID(st.dt46SID, dropPersistedRecords)
		st.dt46SID = netip.Addr{}
	}
	return true
}

// irbOnlyLocator returns the locator of vrfName's IRB-only SIDs, "" when
// vrfName is not IRB-only.
func (e *Exporter) irbOnlyLocator(vrfName string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if st, ok := e.vrfs[vrfName]; ok && st.irbOnly {
		return st.binding.DefaultLocator
	}
	return ""
}
