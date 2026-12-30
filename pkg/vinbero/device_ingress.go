package vinbero

import (
	"errors"
	"fmt"
	"slices"

	"github.com/takehaya/vinbero/pkg/vrf"
	"go.uber.org/zap"
)

type deviceIngress struct {
	mgr     *vrf.Manager
	prog    vrf.Programmer
	resolve func(string) (uint32, error)
	lookup  func(uint32) (vrf.Links, error)
}

// SetDeviceVRFs connects new attachments to the maps programmed at boot.
// Call before AttachConfigDevices and before starting the device watcher.
func (v *Vinbero) SetDeviceVRFs(m *vrf.Manager) {
	v.ingress = &deviceIngress{m, v.mapOps, vrf.ResolveByName, vrf.SnapshotLinkByIndex}
}

type staleIngress struct {
	name  string
	index uint32
}

func (s *staleIngress) Error() string {
	return fmt.Sprintf("%s still needs ingress repair on ifindex %d", s.name, s.index)
}
func (s *staleIngress) Unwrap() error { return vrf.ErrIngressChanged }

func (i *deviceIngress) inspect(s *staleIngress) (vrf.LinkInfo, vrf.DeviceRepair, error) {
	links, err := i.lookup(s.index)
	if err != nil {
		// Retry a failed netlink read once. A successful read that shows
		// the name moved must still stop the attach.
		if links, err = i.lookup(s.index); err != nil {
			return vrf.LinkInfo{}, vrf.DeviceRepair{}, fmt.Errorf("could not read %s twice by ifindex %d. Retry the attach: %w", s.name, s.index, err)
		}
	}
	port, ok := links[s.index]
	if !ok || port.Name != s.name && !slices.Contains(port.AltNames, s.name) {
		return port, vrf.DeviceRepair{}, fmt.Errorf("%w: %s no longer names ifindex %d", vrf.ErrIngressChanged, s.name, s.index)
	}
	repair, err := i.mgr.CheckDevice(s.index, port)
	return port, repair, err
}

// A closed VRF table would discard the outer packets of an L2 circuit.
// Leave that port masterless, but still check its ACs before opening XDP.
func (v *Vinbero) keepMasterless(index uint32, repair vrf.DeviceRepair) (bool, error) {
	if repair.Table == 0 || !v.ingress.mgr.TableClosed(repair.Table) {
		return false, nil
	}
	// A saved record can outlast the circuit if the final save of a
	// delete fails. Only a circuit in the map needs the exception.
	return v.hasHeadendL2(index, false)
}

func (v *Vinbero) checkIngressLocked(a *deviceAttachment, restoreMember bool) error {
	if v.ingress == nil {
		return nil
	}
	s := &staleIngress{a.Name, uint32(a.Ifindex)}
	a.ingressRevision = v.ingress.mgr.IngressRevision()
	_, repair, err := v.ingress.inspect(s)
	if err != nil {
		return err
	}
	if repair.Reconcile || restoreMember && repair.Master != "" {
		return s
	}
	// A failed bridge join is best effort. Recheck the L2 exception
	// against the current port before allowing a missing VRF master.
	if repair.Table != 0 {
		skip, err := v.keepMasterless(s.index, repair)
		if err != nil {
			return err
		}
		if !skip {
			return s
		}
	}
	return nil
}

// attachLocked retries once, including the name lookup. Reconcile calls
// HoldsPort, which takes devMu. Drop devMu before taking the RPC lock and
// release the RPC lock before asking the driver to attach.
func (v *Vinbero) attachLocked(name, mode string) (*deviceAttachment, error) {
	a, err := v.attachOnceLocked(name, mode, true)
	var stale *staleIngress
	if !errors.As(err, &stale) {
		return a, err
	}
	v.devMu.Unlock()
	err = v.repairIngress(stale)
	v.devMu.Lock()
	if err != nil {
		return nil, fmt.Errorf("restore ingress before attaching %s: %w", name, err)
	}
	return v.attachOnceLocked(name, mode, false)
}

func (v *Vinbero) repairIngress(s *staleIngress) error {
	i := v.ingress
	mu := i.mgr.MutationLock()
	mu.Lock()
	defer mu.Unlock()
	port, repair, err := i.inspect(s)
	if err != nil {
		return err
	}
	if repair.Master != "" {
		skip, err := v.keepMasterless(s.index, repair)
		if err != nil {
			return err
		}
		if skip {
			v.logger.Warn("Leaving L2 headend circuit off a VRF with a closed table",
				zap.String("device", port.Name), zap.String("vrf", repair.Master), zap.Uint32("table", repair.Table))
		} else if err := v.resMgr.RestoreMember(repair.Member, s.index, repair.Master, repair.MasterIndex, repair.Table); err != nil {
			if repair.Table != 0 {
				return fmt.Errorf("%w: restore %s to VRF %s: %w", vrf.ErrIngressChanged, port.Name, repair.Master, err)
			}
			// As at boot, a runtime bridge member the kernel refuses
			// must not prevent attachment. Its AC still classifies it.
			v.logger.Warn("Could not restore bridge member", zap.String("device", port.Name), zap.String("bridge", repair.Master), zap.Error(err))
		}
	}
	if !repair.Reconcile {
		return nil
	}
	return i.mgr.ReconcileDevice(s.index, port, i.resolve, i.prog)
}
