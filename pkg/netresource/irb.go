package netresource

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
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
func (m *ResourceManager) ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression bool) error {
	params, err := parseIRBNetlinkParams(anycastMAC, anycastIPv4, anycastIPv6)
	if err != nil {
		return err
	}
	brLink, vrfLink, err := lookupIRBLinks(bridgeName, l3VRFName)
	if err != nil {
		return err
	}

	tracked, had := m.GetIRBByBridge(bridgeName)
	origMAC := tracked.OriginalMAC
	if origMAC == "" && len(brLink.Attrs().HardwareAddr) == 6 {
		origMAC = brLink.Attrs().HardwareAddr.String()
	}

	if err := m.applyIRBNetlink(brLink, vrfLink, params, had, tracked.AnycastIPv4, tracked.AnycastIPv6); err != nil {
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
	g := m.upsertIRBInState(rec)
	if err := m.waitDurable(g); err != nil {
		return fmt.Errorf("persist state after configuring IRB on bridge %s: %w", bridgeName, err)
	}
	m.logger.Info("Configured IRB on bridge",
		zap.String("bridge", bridgeName),
		zap.String("l3_vrf", l3VRFName),
		zap.String("anycast_mac", rec.AnycastMAC))
	return nil
}

// TeardownIRB removes managed Anycast IPv4/IPv6 addresses, unenslaves bridgeName
// from its VRF master, restores the saved original MAC when present, and deletes
// the ManagedIRB state record.
func (m *ResourceManager) TeardownIRB(bridgeName string) error {
	tracked, had := m.GetIRBByBridge(bridgeName)
	if !had {
		return nil
	}
	if err := m.teardownIRBNetlink(tracked); err != nil {
		return err
	}
	g := m.deleteIRBFromState(bridgeName)
	if err := m.waitDurable(g); err != nil {
		return fmt.Errorf("persist state after tearing down IRB on bridge %s: %w", bridgeName, err)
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

func (m *ResourceManager) reconcileIRBLocked(irb *ManagedIRB) error {
	params, err := parseIRBNetlinkParams(irb.AnycastMAC, irb.AnycastIPv4, irb.AnycastIPv6)
	if err != nil {
		return err
	}
	brLink, vrfLink, err := lookupIRBLinks(irb.BridgeName, irb.L3VRF)
	if err != nil {
		return err
	}
	if irb.OriginalMAC == "" && len(brLink.Attrs().HardwareAddr) == 6 {
		irb.OriginalMAC = brLink.Attrs().HardwareAddr.String()
	}
	return m.applyIRBNetlink(brLink, vrfLink, params, true, "", "")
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
) error {
	bridgeName := brLink.Attrs().Name
	vrfIdx := vrfLink.Attrs().Index
	prevMaster := brLink.Attrs().MasterIndex
	if !alreadyTracked && prevMaster != 0 && prevMaster != vrfIdx {
		return fmt.Errorf("bridge %s is already enslaved to master ifindex %d", bridgeName, prevMaster)
	}

	prevMAC := append(net.HardwareAddr(nil), brLink.Attrs().HardwareAddr...)
	var rollbackSteps []func()
	rollback := func() {
		for i := len(rollbackSteps) - 1; i >= 0; i-- {
			rollbackSteps[i]()
		}
	}

	// Lock BR_SET_MAC_ADDR before enslaving so bridge MAC stays fixed across
	// port churn. Only a MAC that differs is set: the kernel answers every
	// set, of the same MAC too, with NETDEV_CHANGEADDR, on which ARP and ND
	// flush the bridge's neighbours, the permanent SVI neighbours that a
	// restart keeps included. A bridge that has the anycast MAC already got
	// it from an earlier set, which locked it.
	if !slices.Equal(prevMAC, params.mac) {
		if err := netlink.LinkSetHardwareAddr(brLink, params.mac); err != nil {
			return fmt.Errorf("set hardware addr on bridge %s: %w", bridgeName, err)
		}
		if len(prevMAC) == 6 {
			rollbackSteps = append(rollbackSteps, func() { _ = netlink.LinkSetHardwareAddr(brLink, prevMAC) })
		}
	}

	// Enslave to L3 VRF and bring link UP before adding Anycast IPv4/IPv6 so
	// master transitions never flush newly installed IPv6 addresses.
	masterUndo, err := enslaveBridgeToVRF(brLink, vrfLink, prevMaster)
	if err != nil {
		rollback()
		return err
	}
	if masterUndo != nil {
		rollbackSteps = append(rollbackSteps, masterUndo)
	}
	if err := netlink.LinkSetUp(brLink); err != nil {
		rollback()
		return fmt.Errorf("set bridge %s up: %w", bridgeName, err)
	}

	m.disableBridgeRedirects(bridgeName)

	if err := replaceIRBAddrs(brLink, params, prevIPv4, prevIPv6, &rollbackSteps); err != nil {
		rollback()
		return err
	}
	return nil
}

func enslaveBridgeToVRF(brLink, vrfLink netlink.Link, prevMaster int) (func(), error) {
	bridgeName := brLink.Attrs().Name
	if prevMaster == vrfLink.Attrs().Index {
		return nil, nil
	}
	var prevMasterLink netlink.Link
	if prevMaster != 0 {
		prevMasterLink, _ = netlink.LinkByIndex(prevMaster)
		if err := netlink.LinkSetNoMaster(brLink); err != nil {
			return nil, fmt.Errorf("unenslave bridge %s from prior master: %w", bridgeName, err)
		}
	}
	if err := netlink.LinkSetMaster(brLink, vrfLink); err != nil {
		if prevMasterLink != nil {
			_ = netlink.LinkSetMaster(brLink, prevMasterLink)
		}
		return nil, fmt.Errorf("enslave bridge %s to VRF %s: %w", bridgeName, vrfLink.Attrs().Name, err)
	}
	return func() {
		_ = netlink.LinkSetNoMaster(brLink)
		if prevMasterLink != nil {
			_ = netlink.LinkSetMaster(brLink, prevMasterLink)
		}
	}, nil
}

// replaceIRBAddrs installs new Anycast addresses before deleting stale ones
// (make-before-break) so an add failure never leaves the bridge without its
// prior IPs. The rollback takes off only the addresses the bridge did not
// have before the call, and puts back the prior ones it deleted: a start or
// a first attach over a bridge that has an anycast address already (the
// previous run's, or the operator's) keeps it when a later step fails.
func replaceIRBAddrs(brLink netlink.Link, params irbNetlinkParams, prevIPv4, prevIPv6 string, rollbackSteps *[]func()) error {
	bridgeName := brLink.Attrs().Name
	had, err := linkAddrSet(brLink)
	if err != nil {
		return fmt.Errorf("list the addresses of %s: %w", bridgeName, err)
	}
	for _, a := range []struct {
		addr      *netlink.Addr
		key, cidr string
	}{{params.v4, "anycast_ipv4", params.v4Str}, {params.v6, "anycast_ipv6", params.v6Str}} {
		if a.addr == nil {
			continue
		}
		if err := netlink.AddrReplace(brLink, a.addr); err != nil {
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

// linkAddrSet returns the addresses of link, as prefixes, of both families.
func linkAddrSet(link netlink.Link) (map[string]bool, error) {
	list, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(list))
	for _, a := range list {
		set[a.IPNet.String()] = true
	}
	return set, nil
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

func (m *ResourceManager) teardownIRBNetlink(tracked ManagedIRB) error {
	brLink, err := netlink.LinkByName(tracked.BridgeName)
	switch {
	case errors.As(err, &netlink.LinkNotFoundError{}):
		m.logger.Warn("IRB bridge already absent; removing state entry only", zap.String("bridge", tracked.BridgeName))
		return nil
	case err != nil:
		return fmt.Errorf("bridge %s lookup: %w", tracked.BridgeName, err)
	}
	if _, ok := brLink.(*netlink.Bridge); !ok {
		m.logger.Warn("link with IRB bridge name is not a bridge; removing state entry only",
			zap.String("bridge", tracked.BridgeName), zap.String("type", brLink.Type()))
		return nil
	}
	if tracked.AnycastIPv4 != "" {
		if err := delAddrCIDR(brLink, tracked.AnycastIPv4); err != nil {
			return fmt.Errorf("delete anycast_ipv4 %s from %s: %w", tracked.AnycastIPv4, tracked.BridgeName, err)
		}
	}
	if tracked.AnycastIPv6 != "" {
		if err := delAddrCIDR(brLink, tracked.AnycastIPv6); err != nil {
			return fmt.Errorf("delete anycast_ipv6 %s from %s: %w", tracked.AnycastIPv6, tracked.BridgeName, err)
		}
	}
	if brLink.Attrs().MasterIndex != 0 {
		if err := netlink.LinkSetNoMaster(brLink); err != nil {
			return fmt.Errorf("unenslave bridge %s: %w", tracked.BridgeName, err)
		}
	}
	if tracked.OriginalMAC != "" {
		if origHW, err := net.ParseMAC(tracked.OriginalMAC); err == nil && len(origHW) == 6 {
			if err := netlink.LinkSetHardwareAddr(brLink, origHW); err != nil {
				return fmt.Errorf("restore MAC on bridge %s: %w", tracked.BridgeName, err)
			}
		}
	}
	return nil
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

func delAddrCIDR(link netlink.Link, cidr string) error {
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return err
	}
	if err := netlink.AddrDel(link, addr); err != nil {
		if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	return nil
}

func (m *ResourceManager) upsertIRBInState(rec ManagedIRB) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.state.IRBs {
		if m.state.IRBs[i].BridgeName == rec.BridgeName {
			m.state.IRBs[i] = rec
			return m.stageLocked()
		}
	}
	m.state.IRBs = append(m.state.IRBs, rec)
	return m.stageLocked()
}

func (m *ResourceManager) deleteIRBFromState(bridgeName string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	filtered := m.state.IRBs[:0]
	for _, irb := range m.state.IRBs {
		if irb.BridgeName != bridgeName {
			filtered = append(filtered, irb)
		}
	}
	m.state.IRBs = filtered
	return m.stageLocked()
}
