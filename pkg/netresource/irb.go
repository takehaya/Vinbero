package netresource

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type irbNetlinkParams struct {
	mac   net.HardwareAddr
	v4    *netlink.Addr
	v6    *netlink.Addr
	v4Str string
	v6Str string
}

func parseIRBNetlinkParams(anycastMAC, anycastIPv4, anycastIPv6 string) (irbNetlinkParams, error) {
	hw, err := net.ParseMAC(anycastMAC)
	if err != nil || len(hw) != 6 {
		return irbNetlinkParams{}, fmt.Errorf("invalid anycast_mac %q", anycastMAC)
	}
	p := irbNetlinkParams{mac: hw, v4Str: anycastIPv4, v6Str: anycastIPv6}
	if anycastIPv4 != "" {
		addr, err := netlink.ParseAddr(anycastIPv4)
		if err != nil || addr.IP.To4() == nil {
			return irbNetlinkParams{}, fmt.Errorf("invalid anycast_ipv4 %q", anycastIPv4)
		}
		p.v4 = addr
	}
	if anycastIPv6 != "" {
		addr, err := netlink.ParseAddr(anycastIPv6)
		if err != nil || addr.IP.To4() != nil || addr.IP.To16() == nil {
			return irbNetlinkParams{}, fmt.Errorf("invalid anycast_ipv6 %q", anycastIPv6)
		}
		// Disable DAD so multi-PE Anycast IPv6 addresses activate immediately without conflict.
		addr.Flags = unix.IFA_F_NODAD
		p.v6 = addr
	}
	return p, nil
}

// ConfigureIRB configures bridgeName as an SVI for EVPN IRB: sets the
// Anycast MAC (locking BR_SET_MAC_ADDR), enslaves the bridge to l3VRFName, brings
// it up before configuring Anycast IPv4/IPv6 addresses (IFA_F_NODAD on IPv6),
// disables ICMP redirects best-effort, and persists the ManagedIRB record.
// It refuses a bridge whose path to the node's stack is closed
// (ErrIRBBridgeClosed), such as the bridge of a CNI L2 network, before it
// changes anything.
// When the record cannot be written, the bridge and the record in memory are
// put back as they were before the call, and the error says so: a record that
// stayed in memory would be written by the next save and attached at the next
// start, although the attach was reported as failed.
func (m *ResourceManager) ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression bool) error {
	return m.configureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode, arpNdSuppression, false)
}

// BootIRBOps applies configured IRBs with the same tolerance for missing
// IPv6 as recorded IRBs. RPC attaches use ResourceManager directly.
type BootIRBOps struct{ *ResourceManager }

func (m BootIRBOps) ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression bool) error {
	return m.configureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode, arpNdSuppression, true)
}

func (m *ResourceManager) configureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression, tolerateNoIPv6 bool) error {
	params, err := parseIRBNetlinkParams(anycastMAC, anycastIPv4, anycastIPv6)
	if err != nil {
		return err
	}
	brLink, vrfLink, err := lookupIRBLinks(bridgeName, l3VRFName)
	if err != nil {
		return err
	}
	if err := checkIRBBridgeOpen(brLink, params.v6 != nil); err != nil {
		return err
	}

	tracked, had := m.GetIRBByBridge(bridgeName)
	origMAC := tracked.OriginalMAC
	if origMAC == "" && len(brLink.Attrs().HardwareAddr) == 6 {
		origMAC = brLink.Attrs().HardwareAddr.String()
	}

	undo, err := m.applyIRBNetlink(brLink, vrfLink, params, had, tracked.AnycastIPv4, tracked.AnycastIPv6, tolerateNoIPv6)
	if err != nil {
		return err
	}

	rec := ManagedIRB{
		BridgeName:       bridgeName,
		OwnerVRF:         ownerVRF,
		L3VRF:            l3VRFName,
		AnycastMAC:       params.mac.String(),
		AnycastIPv4:      anycastIPv4,
		AnycastIPv6:      anycastIPv6,
		Mode:             mode,
		ArpNdSuppression: arpNdSuppression,
		OriginalMAC:      origMAC,
	}
	if err := m.saveSwapped(swapIRB(bridgeName, &rec), "IRB on bridge "+bridgeName); err != nil {
		if had && tracked == rec {
			// The record on disk already says this IRB is applied: what
			// the call put back on the bridge stays. The write that
			// failed was another change's.
			return err
		}
		undo()
		return fmt.Errorf("%w (the IRB changes to bridge %s are undone; retry the attach)", err, bridgeName)
	}
	m.logger.Info("Configured IRB on bridge",
		zap.String("bridge", bridgeName),
		zap.String("l3_vrf", l3VRFName),
		zap.String("anycast_mac", rec.AnycastMAC))
	return nil
}

// TeardownIRB removes managed Anycast IPv4/IPv6 addresses, unenslaves bridgeName
// from its VRF master, restores the saved original MAC when present, and deletes
// the ManagedIRB state record. When the deletion cannot be written, the record
// stays and the IRB is put back on the bridge, so the kernel, memory and the
// file keep agreeing.
func (m *ResourceManager) TeardownIRB(bridgeName string) error {
	tracked, had := m.GetIRBByBridge(bridgeName)
	if !had {
		return nil
	}
	changed, err := m.teardownIRBNetlink(tracked)
	if err != nil {
		return err
	}
	if err := m.saveSwapped(swapIRB(bridgeName, nil), "IRB on bridge "+bridgeName); err != nil {
		if !changed {
			return err
		}
		if _, rerr := m.applyIRBRecord(&tracked); rerr != nil {
			return fmt.Errorf("%w; putting the IRB back on bridge %s failed too: %v", err, bridgeName, rerr)
		}
		return fmt.Errorf("%w (the IRB is back on bridge %s; retry the detach)", err, bridgeName)
	}
	m.logger.Info("Tore down IRB on bridge", zap.String("bridge", bridgeName))
	return nil
}

// ListIRBs returns a copy of all tracked ManagedIRB records.
func (m *ResourceManager) ListIRBs() []ManagedIRB {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ManagedIRB, len(m.state.IRBs))
	copy(out, m.state.IRBs)
	return out
}

// GetIRBByBridge returns the tracked ManagedIRB for bridgeName.
func (m *ResourceManager) GetIRBByBridge(bridgeName string) (ManagedIRB, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, irb := range m.state.IRBs {
		if irb.BridgeName == bridgeName {
			return irb, true
		}
	}
	return ManagedIRB{}, false
}

// ErrIRBInUse: the bridge or VRF to delete is named by an IRB record.
var ErrIRBInUse = errors.New("used by an IRB")

// refuseIRBUser returns ErrIRBInUse, with the detach that frees it, when an
// IRB record names device as its bridge or its L3 VRF: deleting either
// would leave a record that stops the next start. The walk is over the IRB
// records, one per bridge, for an operator's delete.
func (m *ResourceManager) refuseIRBUser(device string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, irb := range m.state.IRBs {
		var role string
		switch device {
		case irb.BridgeName:
			role = "bridge"
		case irb.L3VRF:
			role = "L3 VRF"
		default:
			continue
		}
		owner := irb.OwnerVRF
		if owner == "" {
			owner = m.bridgeOwnerLocked(irb.BridgeName)
		}
		return fmt.Errorf("%s is the %s of the IRB on bridge %s (VRF %s): %w; detach the IRB first (vinbero vrf irb-detach --vrf %s)",
			device, role, irb.BridgeName, owner, ErrIRBInUse, owner)
	}
	return nil
}

// bridgeOwnerLocked is the VRF an IRB record of an older version, which
// has no owner, is seeded under at the start: the bridge record's VRF, or
// the bridge's name when that is empty too. Callers hold m.mu.
func (m *ResourceManager) bridgeOwnerLocked(bridge string) string {
	if i := slices.IndexFunc(m.state.Bridges, func(b ManagedBridge) bool { return b.Name == bridge }); i >= 0 && m.state.Bridges[i].VRF != "" {
		return m.state.Bridges[i].VRF
	}
	return bridge
}

// reconcileIRBsLocked puts every recorded IRB on its bridge at the start.
// An IRB whose bridge is gone (no device of the name, or one of another
// kind: an older vinberod let a bridge with an IRB record be deleted) is
// dropped from the state with a warning, as a detach of it would do,
// instead of stopping the start. One whose bridge is closed to an IRB
// (ErrIRBBridgeClosed) is logged and kept. Any other failure stops it
// (reconcileFix). Each bridge's addresses are listed on their own right
// before its move (listLinkAddrs). Callers hold m.mu.
func (m *ResourceManager) reconcileIRBsLocked() error {
	if len(m.state.IRBs) == 0 {
		return nil
	}
	kept := make([]ManagedIRB, 0, len(m.state.IRBs))
	for _, irb := range m.state.IRBs {
		br, err := bridgeLink(irb.BridgeName)
		if err == nil && br == nil {
			m.logger.Warn("Reconcile: dropping the IRB of a bridge that is gone",
				zap.String("bridge", irb.BridgeName), zap.String("vrf", irb.OwnerVRF))
			continue
		}
		if err == nil {
			_, err = m.applyIRBRecord(&irb)
		}
		if errors.Is(err, ErrIRBBridgeClosed) {
			// The bridge has changed under the record (a CNI L2 network
			// took it): the gateway cannot work there, and the rest of
			// the node can. The record stays for a detach or a repaired
			// bridge.
			m.logger.Error("Reconcile: not putting the IRB on its bridge; detach the IRB or repair the bridge",
				zap.String("bridge", irb.BridgeName), zap.String("vrf", irb.OwnerVRF), zap.Error(err))
			kept = append(kept, irb)
			continue
		}
		if err != nil {
			return m.reconcileFix("irb "+irb.BridgeName, err)
		}
		kept = append(kept, irb)
	}
	m.state.IRBs = kept
	return nil
}

// applyIRBRecord puts a recorded IRB on its bridge and returns the undo of
// what it changed. It fills in the original MAC when the record has none.
func (m *ResourceManager) applyIRBRecord(irb *ManagedIRB) (func(), error) {
	params, err := parseIRBNetlinkParams(irb.AnycastMAC, irb.AnycastIPv4, irb.AnycastIPv6)
	if err != nil {
		return nil, err
	}
	brLink, vrfLink, err := lookupIRBLinks(irb.BridgeName, irb.L3VRF)
	if err != nil {
		return nil, err
	}
	if err := checkIRBBridgeOpen(brLink, params.v6 != nil); err != nil {
		return nil, err
	}
	if irb.OriginalMAC == "" && len(brLink.Attrs().HardwareAddr) == 6 {
		irb.OriginalMAC = brLink.Attrs().HardwareAddr.String()
	}
	return m.applyIRBNetlink(brLink, vrfLink, params, true, irb.AnycastIPv4, irb.AnycastIPv6, true)
}

func lookupIRBLinks(bridgeName, l3VRFName string) (netlink.Link, netlink.Link, error) {
	brLink, err := netlink.LinkByName(bridgeName)
	if err != nil {
		return nil, nil, fmt.Errorf("bridge %s lookup: %w", bridgeName, err)
	}
	if _, ok := brLink.(*netlink.Bridge); !ok {
		return nil, nil, fmt.Errorf("link %s is %s, not a bridge device", bridgeName, brLink.Type())
	}
	vrfLink, err := netlink.LinkByName(l3VRFName)
	if err != nil {
		return nil, nil, fmt.Errorf("l3_vrf %s lookup: %w", l3VRFName, err)
	}
	if _, ok := vrfLink.(*netlink.Vrf); !ok {
		return nil, nil, fmt.Errorf("link %s is %s, not a VRF device", l3VRFName, vrfLink.Type())
	}
	return brLink, vrfLink, nil
}

func (m *ResourceManager) applyIRBNetlink(
	brLink, vrfLink netlink.Link,
	params irbNetlinkParams,
	alreadyTracked bool,
	prevIPv4, prevIPv6 string,
	tolerateNoIPv6 bool,
) (undo func(), err error) {
	bridgeName := brLink.Attrs().Name
	vrfIdx := vrfLink.Attrs().Index
	prevMaster := brLink.Attrs().MasterIndex
	if !alreadyTracked && prevMaster != 0 && prevMaster != vrfIdx {
		return nil, fmt.Errorf("bridge %s is already enslaved to master ifindex %d", bridgeName, prevMaster)
	}

	prevMAC := append(net.HardwareAddr(nil), brLink.Attrs().HardwareAddr...)
	var rollbackSteps []func()
	rollback := func() {
		for i := len(rollbackSteps) - 1; i >= 0; i-- {
			rollbackSteps[i]()
		}
	}

	// Lock BR_SET_MAC_ADDR before enslaving so bridge MAC stays fixed across
	// port churn (needMACSet).
	if m.needMACSet(brLink, params.mac) {
		if err := netlink.LinkSetHardwareAddr(brLink, params.mac); err != nil {
			return nil, fmt.Errorf("set hardware addr on bridge %s: %w", bridgeName, err)
		}
		if len(prevMAC) == 6 {
			rollbackSteps = append(rollbackSteps, func() { _ = netlink.LinkSetHardwareAddr(brLink, prevMAC) })
		}
	}

	// Read this bridge's addresses in one strict-check dump right before its
	// move: a master change below takes the IPv6 ones off for a moment
	// (keepListedIPv6Addrs puts them back), and an address added to this
	// bridge while earlier bridges were reconciled is still seen here.
	before, err := listLinkAddrs(brLink, netlink.FAMILY_ALL)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("list the addresses of %s: %w", bridgeName, err)
	}
	had := prefixSet(before)

	// Enslave to L3 VRF and bring link UP before adding Anycast IPv4/IPv6 so
	// master transitions never flush newly installed IPv6 addresses.
	masterUndo, err := m.enslaveBridgeToVRF(brLink, vrfLink, prevMaster, before)
	if err != nil {
		rollback()
		return nil, err
	}
	if masterUndo != nil {
		rollbackSteps = append(rollbackSteps, masterUndo)
	}
	if err := netlink.LinkSetUp(brLink); err != nil {
		rollback()
		return nil, fmt.Errorf("set bridge %s up: %w", bridgeName, err)
	}

	m.disableBridgeRedirects(bridgeName)

	if err := m.replaceIRBAddrs(brLink, params, had, prevIPv4, prevIPv6, tolerateNoIPv6, &rollbackSteps); err != nil {
		rollback()
		return nil, err
	}
	return rollback, nil
}

// macAssignType reads how the device's MAC was assigned (NET_ADDR_*);
// tests replace it. sysfs shows the devices of the network namespace it
// was mounted in, so an entry whose ifindex is not the device's (vinberod
// entered another namespace without mounting sysfs again) is an error.
var macAssignType = func(name string, ifindex int) (int, error) {
	dir := filepath.Join("/sys/class/net", name)
	idx, err := readSysfsInt(filepath.Join(dir, "ifindex"))
	if err != nil {
		return 0, err
	}
	if idx != ifindex {
		return 0, fmt.Errorf("%s in sysfs has ifindex %d, not %d: sysfs is another network namespace's", name, idx, ifindex)
	}
	return readSysfsInt(filepath.Join(dir, "addr_assign_type"))
}

func readSysfsInt(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// netAddrSet is NET_ADDR_SET: the MAC was set, which locks a bridge's MAC
// (br_stp_recalculate_bridge_id leaves it alone across port churn).
const netAddrSet = 3

// needMACSet reports whether the bridge needs the anycast MAC set. The
// kernel answers every set, of the same MAC too, with NETDEV_CHANGEADDR, on
// which ARP and ND flush the bridge's neighbours, the permanent SVI
// neighbours that a restart keeps included. So a bridge that has the MAC
// already is set only when its MAC was not set (it came from a port, and
// would follow the ports). When that cannot be read, the set is skipped:
// the bridge got the anycast MAC from an earlier set in all but that case.
func (m *ResourceManager) needMACSet(br netlink.Link, want net.HardwareAddr) bool {
	if !slices.Equal(br.Attrs().HardwareAddr, want) {
		return true
	}
	t, err := macAssignType(br.Attrs().Name, br.Attrs().Index)
	if err != nil {
		m.logger.Warn("cannot read how the bridge got its MAC; not setting the anycast MAC it has already, which stays unlocked if it came from a port",
			zap.String("bridge", br.Attrs().Name), zap.Error(err))
		return false
	}
	return t != netAddrSet
}

// enslaveBridgeToVRF moves the bridge to the L3 VRF and returns the undo.
// Both keep the bridge's configured IPv6 addresses, which the VRF driver's
// cycle of the bridge would take off: the operator's, and a prior anycast
// address that a rollback must leave on the bridge. The move takes them
// from before (keepListedIPv6Addrs), listed for this bridge alone right
// before the move. The undo lists them again (keepIPv6Addrs).
func (m *ResourceManager) enslaveBridgeToVRF(brLink, vrfLink netlink.Link, prevMaster int, before []netlink.Addr) (func(), error) {
	bridgeName := brLink.Attrs().Name
	if prevMaster == vrfLink.Attrs().Index {
		return nil, nil
	}
	var prevMasterLink netlink.Link
	if prevMaster != 0 {
		prevMasterLink, _ = netlink.LinkByIndex(prevMaster)
	}
	err := m.keepListedIPv6Addrs(brLink, before, func() error {
		if prevMaster != 0 {
			if err := netlink.LinkSetNoMaster(brLink); err != nil {
				return fmt.Errorf("unenslave bridge %s from prior master: %w", bridgeName, err)
			}
		}
		if err := netlink.LinkSetMaster(brLink, vrfLink); err != nil {
			if prevMasterLink != nil {
				_ = netlink.LinkSetMaster(brLink, prevMasterLink)
			}
			return fmt.Errorf("enslave bridge %s to VRF %s: %w", bridgeName, vrfLink.Attrs().Name, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return func() {
		_ = m.keepIPv6Addrs(brLink, func() error {
			_ = netlink.LinkSetNoMaster(brLink)
			if prevMasterLink != nil {
				_ = netlink.LinkSetMaster(brLink, prevMasterLink)
			}
			return nil
		})
	}, nil
}

// replaceIRBAddrs installs new Anycast addresses before deleting stale ones
// (make-before-break) so an add failure never leaves the bridge without its
// prior IPs. The rollback takes off only the addresses the bridge did not
// have before the call, and puts back the prior ones it deleted: a start or
// a first attach over a bridge that has an anycast address already (the
// previous run's, or the operator's) keeps it when a later step fails.
// had is the bridge's addresses before the call. When tolerateNoIPv6 is set
// (a start), an anycast IPv6 address on a bridge with no IPv6 device is a
// warning that leaves it off, not a failure of the start.
func (m *ResourceManager) replaceIRBAddrs(brLink netlink.Link, params irbNetlinkParams, had map[string]bool, prevIPv4, prevIPv6 string, tolerateNoIPv6 bool, rollbackSteps *[]func()) error {
	bridgeName := brLink.Attrs().Name
	for _, a := range []struct {
		addr      *netlink.Addr
		key, cidr string
	}{{params.v4, "anycast_ipv4", params.v4Str}, {params.v6, "anycast_ipv6", params.v6Str}} {
		if a.addr == nil {
			continue
		}
		if err := netlink.AddrReplace(brLink, a.addr); err != nil {
			if tolerateNoIPv6 && a.addr.IP.To4() == nil && noIPv6OnLink(brLink, err) {
				m.logger.Warn("the bridge has no IPv6 device, so its anycast IPv6 address is left off and the rest of the IRB is set",
					zap.String("bridge", bridgeName), zap.String("address", a.cidr),
					zap.String("reason", "an MTU below 1280, or no IPv6 on the host"), zap.Error(err))
				continue
			}
			return fmt.Errorf("set %s %s on %s: %w", a.key, a.cidr, bridgeName, err)
		}
		if !had[a.addr.IPNet.String()] {
			addr := a.addr
			*rollbackSteps = append(*rollbackSteps, func() { _ = netlink.AddrDel(brLink, addr) })
		}
	}
	for _, p := range []struct{ key, prev, cur string }{
		{"anycast_ipv4", prevIPv4, params.v4Str}, {"anycast_ipv6", prevIPv6, params.v6Str},
	} {
		if p.prev == "" || p.prev == p.cur {
			continue
		}
		if err := delAddrCIDR(brLink, p.prev); err != nil {
			return fmt.Errorf("remove prior %s %s from %s: %w", p.key, p.prev, bridgeName, err)
		}
		if addr, err := parseAnycastAddr(p.prev); err == nil && had[addr.IPNet.String()] {
			*rollbackSteps = append(*rollbackSteps, func() { _ = netlink.AddrReplace(brLink, addr) })
		}
	}
	return nil
}

// prefixSet returns the addresses of list as prefixes.
func prefixSet(list []netlink.Addr) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, a := range list {
		set[a.IPNet.String()] = true
	}
	return set
}

// parseAnycastAddr parses a recorded anycast address the way
// parseIRBNetlinkParams does: an IPv6 one without DAD.
func parseAnycastAddr(cidr string) (*netlink.Addr, error) {
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return nil, err
	}
	if addr.IP.To4() == nil {
		addr.Flags = unix.IFA_F_NODAD
	}
	return addr, nil
}

// teardownIRBNetlink takes the IRB off its bridge and reports whether it
// changed the bridge: one already gone, or of another kind, is left alone.
func (m *ResourceManager) teardownIRBNetlink(tracked ManagedIRB) (changed bool, err error) {
	brLink, err := netlink.LinkByName(tracked.BridgeName)
	switch {
	case errors.As(err, &netlink.LinkNotFoundError{}):
		m.logger.Warn("IRB bridge already absent; removing state entry only", zap.String("bridge", tracked.BridgeName))
		return false, nil
	case err != nil:
		return false, fmt.Errorf("bridge %s lookup: %w", tracked.BridgeName, err)
	}
	if _, ok := brLink.(*netlink.Bridge); !ok {
		m.logger.Warn("link with IRB bridge name is not a bridge; removing state entry only",
			zap.String("bridge", tracked.BridgeName), zap.String("type", brLink.Type()))
		return false, nil
	}
	if tracked.AnycastIPv4 != "" {
		if err := delAddrCIDR(brLink, tracked.AnycastIPv4); err != nil {
			return false, fmt.Errorf("delete anycast_ipv4 %s from %s: %w", tracked.AnycastIPv4, tracked.BridgeName, err)
		}
	}
	if tracked.AnycastIPv6 != "" {
		if err := delAddrCIDR(brLink, tracked.AnycastIPv6); err != nil {
			return false, fmt.Errorf("delete anycast_ipv6 %s from %s: %w", tracked.AnycastIPv6, tracked.BridgeName, err)
		}
	}
	if brLink.Attrs().MasterIndex != 0 {
		// The operator's IPv6 addresses on the bridge stay (keepIPv6Addrs).
		if err := m.keepIPv6Addrs(brLink, func() error { return netlink.LinkSetNoMaster(brLink) }); err != nil {
			return false, fmt.Errorf("unenslave bridge %s: %w", tracked.BridgeName, err)
		}
	}
	if tracked.OriginalMAC != "" {
		if origHW, err := net.ParseMAC(tracked.OriginalMAC); err == nil && len(origHW) == 6 {
			if err := netlink.LinkSetHardwareAddr(brLink, origHW); err != nil {
				return false, fmt.Errorf("restore MAC on bridge %s: %w", tracked.BridgeName, err)
			}
		}
	}
	return true, nil
}

func (m *ResourceManager) disableBridgeRedirects(bridgeName string) {
	if bridgeName == "" || bridgeName == "." || bridgeName == ".." || strings.ContainsAny(bridgeName, "/\\") {
		return
	}
	for _, key := range []string{"accept_redirects", "send_redirects"} {
		p := filepath.Join("/proc/sys/net/ipv4/conf", bridgeName, key)
		if err := os.WriteFile(p, []byte("0"), 0o644); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EROFS) {
				continue
			}
			m.logger.Debug("best-effort sysctl write failed", zap.String("path", p), zap.Error(err))
		}
	}
}

// delAddrCIDR deletes an address of the link. One that is not there is not
// an error, and neither is an IPv6 address on a link or a host without IPv6:
// an MTU below 1280 takes the link's IPv6 device away (the delete then fails
// with ENXIO), and a host booted without IPv6 has no IPv6 address at all
// (EOPNOTSUPP or EAFNOSUPPORT). The address cannot be there in either case,
// and a detach must not fail on it.
func delAddrCIDR(link netlink.Link, cidr string) error {
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return err
	}
	if err := netlink.AddrDel(link, addr); err != nil {
		switch {
		case errors.Is(err, unix.EADDRNOTAVAIL), errors.Is(err, unix.ENOENT):
			return nil
		case addr.IP.To4() == nil && (errors.Is(err, unix.ENXIO) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT)):
			return nil
		}
		return err
	}
	return nil
}

// noIPv6OnLink recognizes an IPv6 add on a bridge without an IPv6
// device. An MTU below 1280 removes the disable_ipv6 file, as does
// deleting the bridge itself. Only the former can be tolerated at boot.
func noIPv6OnLink(br netlink.Link, addErr error) bool {
	if !errors.Is(addErr, unix.EINVAL) && !errors.Is(addErr, unix.ENXIO) &&
		!errors.Is(addErr, unix.EAFNOSUPPORT) && !errors.Is(addErr, unix.EOPNOTSUPP) {
		return false
	}
	name := br.Attrs().Name
	if _, err := os.Stat("/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6"); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	current, err := netlink.LinkByIndex(br.Attrs().Index)
	return err == nil && current.Type() == "bridge" && current.Attrs().Name == name
}

// swapIRB is the saveSwapped swap that sets the record of bridgeName to rec,
// or deletes it when rec is nil. The new list is a copy: the undo gives the
// state the previous one back unchanged.
func swapIRB(bridgeName string, rec *ManagedIRB) func(*ManagedState) (func(), bool) {
	return func(s *ManagedState) (func(), bool) {
		prev := s.IRBs
		idx := slices.IndexFunc(prev, func(irb ManagedIRB) bool { return irb.BridgeName == bridgeName })
		next := slices.Clone(prev)
		switch {
		case rec == nil && idx < 0:
			return func() {}, false
		case rec == nil:
			next = slices.Delete(next, idx, idx+1)
		case idx >= 0 && prev[idx] == *rec:
			return func() {}, false
		case idx >= 0:
			next[idx] = *rec
		default:
			next = append(next, *rec)
		}
		s.IRBs = next
		return func() { s.IRBs = prev }, true
	}
}
