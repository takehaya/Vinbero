package netresource

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

var (
	// ErrNoMember: the port to add does not exist.
	ErrNoMember = errors.New("member interface not found")
	// ErrPersist: the kernel change was made but the state file could not
	// be written; a retry writes it.
	ErrPersist = errors.New("persist state")
	// ErrEnslavedElsewhere: the port already has another master.
	ErrEnslavedElsewhere = errors.New("port is enslaved to another device")
	// ErrBridgeRecreated: the managed bridge's device was removed and made
	// again outside Vinbero under the same name; the watcher of the bridge
	// still follows the old device's ifindex.
	ErrBridgeRecreated = errors.New("the bridge device was recreated outside Vinbero")
)

// enslave makes master the port's master. A port already enslaved to master
// is left alone. A port enslaved to another device is moved when move is
// set (members named at create or attach time, which the caller placed
// deliberately) and refused with ErrEnslavedElsewhere otherwise (members
// added at runtime, whose name may have been reused by an unrelated port).
// The port keeps its configured IPv6 addresses (keepIPv6Addrs).
func (m *ResourceManager) enslave(port, master netlink.Link, move bool) error {
	switch cur := port.Attrs().MasterIndex; {
	case cur == master.Attrs().Index:
		return nil
	case cur != 0 && !move:
		return fmt.Errorf("%w: interface %s is enslaved to another device (ifindex %d); release it first",
			ErrEnslavedElsewhere, port.Attrs().Name, cur)
	}
	set := func() error {
		if err := netlink.LinkSetMaster(port, master); err != nil {
			return fmt.Errorf("enslave %s to %s: %w", port.Attrs().Name, master.Attrs().Name, err)
		}
		return nil
	}
	// Only a VRF device cycles its ports. A port that has no master and goes
	// into a bridge (a pod's veth) keeps its addresses: no address dump for
	// it.
	if _, toVrf := master.(*netlink.Vrf); !toVrf && port.Attrs().MasterIndex == 0 {
		return set()
	}
	return m.keepIPv6Addrs(port, set)
}

// AddBridgeMember enslaves one more port to a managed bridge and records it
// as a runtime member. Adding a port that is already a member succeeds. A
// bridge device that is not the one it was created or adopted as (removed
// and made again outside Vinbero under the same name, with another ifindex)
// is refused with ErrBridgeRecreated: the FDB watcher filters on the
// recorded ifindex, so a MAC learned on the new device would not be
// advertised, and a workload on it would be unreachable from other nodes.
// The bridge has to be attached again.
func (m *ResourceManager) AddBridgeMember(bridge, member string) error {
	mb, ok := m.GetBridgeByName(bridge)
	if !ok {
		return fmt.Errorf("bridge %s is not managed", bridge)
	}
	br, err := bridgeLink(bridge)
	if err != nil {
		return err
	}
	if br == nil {
		return fmt.Errorf("bridge %s: there is no bridge device of that name", bridge)
	}
	if mb.Ifindex != 0 && br.Attrs().Index != int(mb.Ifindex) {
		return fmt.Errorf("%w: bridge %s has ifindex %d, its record %d; attach the bridge again so the FDB watcher follows the new device",
			ErrBridgeRecreated, bridge, br.Attrs().Index, mb.Ifindex)
	}
	port, err := netlink.LinkByName(member)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return fmt.Errorf("%w: %s", ErrNoMember, member)
	}
	if err != nil {
		return fmt.Errorf("member %s lookup: %w", member, err)
	}
	if err := m.enslave(port, br, false); err != nil {
		return err
	}
	m.mu.Lock()
	for i := range m.state.Bridges {
		e := &m.state.Bridges[i]
		if e.Name == bridge && !slices.Contains(e.Members, member) && !slices.Contains(e.RuntimeMembers, member) {
			e.RuntimeMembers = append(e.RuntimeMembers, member)
		}
	}
	// The port had no master, but a device it was released from behind
	// Vinbero's back may still record it.
	m.dropFromOthersLocked(bridge, []memberPort{{name: member, link: port}})
	// Persist even when nothing changed, so a retry after a failed write
	// does not report success with the member still missing on disk.
	g := m.stageLocked()
	m.mu.Unlock()
	if err := m.waitDurable(g); err != nil {
		return fmt.Errorf("%w after adding member %s to bridge %s: %v", ErrPersist, member, bridge, err)
	}
	m.logger.Info("Added bridge member", zap.String("bridge", bridge), zap.String("member", member))
	return nil
}

// bridgeLink returns the bridge device of the name, or nil when there is
// none: no link has the name, or one that is no bridge took it after the
// bridge was deleted (DeleteBridge leaves that one alone too).
func bridgeLink(name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("bridge %s lookup: %w", name, err)
	}
	if _, ok := l.(*netlink.Bridge); !ok {
		return nil, nil
	}
	return l, nil
}

// releasePort looks up member, releases it from br when br is non-nil and
// holds it, and returns all names of the port so recorded altnames are
// dropped with it. A port that is gone returns just [member].
func (m *ResourceManager) releasePort(br netlink.Link, member string) ([]string, error) {
	lookup := netlink.LinkByName
	if m.memberByName != nil {
		lookup = m.memberByName
	}
	names := []string{member}
	port, err := lookup(member)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return names, nil
	}
	if err != nil {
		return nil, fmt.Errorf("member %s lookup: %w", member, err)
	}
	names = memberPort{name: member, link: port}.names()
	if br == nil || port.Attrs().MasterIndex != br.Attrs().Index {
		return names, nil
	}
	if err := netlink.LinkSetNoMaster(port); err != nil && !errors.Is(err, unix.ENODEV) {
		return nil, fmt.Errorf("release %s from %s: %w", member, br.Attrs().Name, err)
	}
	return names, nil
}

// RemoveBridgeMember releases a port from a managed bridge and drops it from
// the bridge's members, whether it was declared at attach time or added at
// runtime. A port that is gone, or no longer enslaved to this bridge, only
// loses its state entry; removing a port that is not a member succeeds. A
// recorded altname of the port goes with it, or the next attach would put
// the port back. A port that goes after its lookup (a pod's veth, which the
// kernel removes a moment after the pod's network namespace) is gone too:
// the kernel answers the release with ENODEV. A bridge device that is gone
// has no ports left, so its members only lose their state entries too; that
// includes a bridge DeleteBridge removed and could not save the removal of,
// which is not managed any more while its VRF still names it.
func (m *ResourceManager) RemoveBridgeMember(bridge, member string) error {
	_, managed := m.GetBridgeByName(bridge)
	br, err := bridgeLink(bridge)
	if err != nil {
		return err
	}
	if br != nil && !managed {
		return fmt.Errorf("bridge %s is not managed", bridge)
	}
	names := []string{member}
	if managed {
		names, err = m.releasePort(br, member)
		if err != nil {
			return err
		}
	}
	isMember := func(n string) bool { return slices.Contains(names, n) }
	m.mu.Lock()
	for i := range m.state.Bridges {
		e := &m.state.Bridges[i]
		if e.Name == bridge {
			e.Members = slices.DeleteFunc(e.Members, isMember)
			e.RuntimeMembers = slices.DeleteFunc(e.RuntimeMembers, isMember)
		}
	}
	g := m.stageLocked()
	m.mu.Unlock()
	if err := m.waitDurable(g); err != nil {
		return fmt.Errorf("%w after removing member %s from bridge %s: %v", ErrPersist, member, bridge, err)
	}
	m.logger.Info("Removed bridge member", zap.String("bridge", bridge), zap.String("member", member))
	return nil
}

// EnslavedRuntimeMembers returns the members added to a managed bridge at
// runtime (AddBridgeMember: a workload's veth) that are still its ports. A
// runtime member that is gone, or now enslaved elsewhere, is left out: it
// carries no traffic of the bridge any more.
func (m *ResourceManager) EnslavedRuntimeMembers(bridge string) ([]string, error) {
	mb, ok := m.GetBridgeByName(bridge)
	if !ok || len(mb.RuntimeMembers) == 0 {
		return nil, nil
	}
	br, err := bridgeLink(bridge)
	if err != nil || br == nil {
		return nil, err
	}
	var out []string
	for _, member := range mb.RuntimeMembers {
		port, err := netlink.LinkByName(member)
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("member %s lookup: %w", member, err)
		}
		if port.Attrs().MasterIndex == br.Attrs().Index {
			out = append(out, member)
		}
	}
	return out, nil
}

// enslaveRuntimeMembers re-enslaves a reconciled bridge's runtime members
// and returns the ones to keep. A runtime member that is gone, or whose name
// now belongs to a port enslaved elsewhere, is dropped with a warning: its
// workload went away while the daemon was down, and that must not block the
// boot. A member that fails for another reason (a lookup or enslave error)
// is kept with a warning, so a transient failure does not forget it; the
// next start tries again. Called by Reconcile with m.mu held.
func (m *ResourceManager) enslaveRuntimeMembers(bridge string, ifindex uint32, members []string) []string {
	if len(members) == 0 {
		return members
	}
	br, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		m.logger.Warn("Reconcile: bridge lookup failed; keeping its runtime members unenslaved",
			zap.String("bridge", bridge), zap.Error(err))
		return members
	}
	kept := make([]string, 0, len(members))
	for _, member := range members {
		port, err := netlink.LinkByName(member)
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			m.logger.Warn("Reconcile: dropping vanished bridge member",
				zap.String("bridge", bridge), zap.String("member", member))
			continue
		}
		if err == nil {
			err = m.enslave(port, br, false)
		}
		switch {
		case err == nil:
		case errors.Is(err, ErrEnslavedElsewhere):
			m.logger.Warn("Reconcile: dropping bridge member",
				zap.String("bridge", bridge), zap.String("member", member), zap.Error(err))
			continue
		default:
			m.logger.Warn("Reconcile: bridge member not enslaved; keeping it for the next start",
				zap.String("bridge", bridge), zap.String("member", member), zap.Error(err))
		}
		kept = append(kept, member)
	}
	return kept
}

// RestoreMember puts a recreated port back on its recorded bridge or VRF
// device. Check both ends before enslaving, and never move a port away
// from another master. The existing membership record stays unchanged.
func (m *ResourceManager) RestoreMember(name string, index uint32, master string, masterIndex, table uint32) error {
	port, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(master)
	if err != nil {
		return err
	}
	_, bridge := link.(*netlink.Bridge)
	vrf, isVRF := link.(*netlink.Vrf)
	if uint32(port.Attrs().Index) != index || uint32(link.Attrs().Index) != masterIndex ||
		!(bridge && table == 0 || isVRF && vrf.Table == table) {
		return fmt.Errorf("port %s or master %s changed before restoring membership", name, master)
	}
	if err := m.enslave(port, link, false); err != nil {
		return err
	}
	m.logger.Warn("Restored device membership before attach", zap.String("device", name), zap.String("master", master))
	return nil
}
