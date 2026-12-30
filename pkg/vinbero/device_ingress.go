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
		return vrf.LinkInfo{}, vrf.DeviceRepair{}, err
	}
	port, ok := links[s.index]
	if !ok || port.Name != s.name && !slices.Contains(port.AltNames, s.name) {
		return port, vrf.DeviceRepair{}, fmt.Errorf("%w: %s no longer names ifindex %d", vrf.ErrIngressChanged, s.name, s.index)
	}
	repair, err := i.mgr.CheckDevice(s.index, port)
	return port, repair, err
}

func (v *Vinbero) checkIngressLocked(a *deviceAttachment, restoreMember bool) error {
	if v.ingress == nil {
		return nil
	}
	s := &staleIngress{a.Name, uint32(a.Ifindex)}
	a.ingressRevision = v.ingress.mgr.IngressRevision()
	_, repair, err := v.ingress.inspect(s)
	// A failed bridge join is best effort. A VRF member still needs its table.
	if err == nil && (repair.Reconcile || repair.Table != 0 || restoreMember && repair.Master != "") {
		return s
	}
	return err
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
		if repair.Table != 0 && v.hasHeadendL2(s.index) && i.mgr.TableClosed(repair.Table) {
			return fmt.Errorf("%w: cannot restore %s to VRF %s with closed table %d while it carries an L2 headend circuit",
				vrf.ErrIngressChanged, port.Name, repair.Master, repair.Table)
		}
		if err := v.resMgr.RestoreMember(repair.Member, s.index, repair.Master, repair.MasterIndex, repair.Table); err != nil {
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
