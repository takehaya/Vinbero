package vinbero

import (
	"errors"
	"fmt"
	"slices"

	"github.com/takehaya/vinbero/pkg/vrf"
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
	return fmt.Sprintf("the ACs or the ifindex (%d) of %s changed again during the attach. Retry it", s.index, s.name)
}
func (s *staleIngress) Unwrap() error { return vrf.ErrIngressChanged }

func (i *deviceIngress) inspect(s *staleIngress) (port vrf.LinkInfo, stale bool, err error) {
	links, err := i.lookup(s.index)
	if err != nil {
		// Retry a failed netlink read once. A successful read that shows
		// the name moved must still stop the attach.
		if links, err = i.lookup(s.index); err != nil {
			return port, false, fmt.Errorf("could not read %s twice by ifindex %d. Retry the attach: %w", s.name, s.index, err)
		}
	}
	port, ok := links[s.index]
	if !ok || port.Name != s.name && !slices.Contains(port.AltNames, s.name) {
		return port, false, fmt.Errorf("%w: %s no longer names ifindex %d", vrf.ErrIngressChanged, s.name, s.index)
	}
	stale, err = i.mgr.CheckDevice(s.index, port)
	return port, stale, err
}

// checkIngressLocked refuses a port whose ACs the data plane does not have
// on its ifindex yet: a staleIngress error asks for a repair.
func (v *Vinbero) checkIngressLocked(a *deviceAttachment) (vrf.LinkInfo, error) {
	if v.ingress == nil {
		return vrf.LinkInfo{}, nil
	}
	s := &staleIngress{a.Name, uint32(a.Ifindex)}
	a.ingressRevision = v.ingress.mgr.IngressRevision()
	port, stale, err := v.ingress.inspect(s)
	if err == nil && stale {
		err = s
	}
	return port, err
}

func (v *Vinbero) warnMasterless(port vrf.LinkInfo) {
	if v.ingress != nil {
		v.ingress.mgr.WarnMasterless(port)
	}
}

// attachLocked retries once, including the name lookup. Reconcile calls
// HoldsPort, which takes devMu. Drop devMu before taking the RPC lock and
// release the RPC lock before asking the driver to attach.
func (v *Vinbero) attachLocked(name, mode string) (*deviceAttachment, error) {
	a, err := v.attachOnceLocked(name, mode)
	var stale *staleIngress
	if !errors.As(err, &stale) {
		return a, err
	}
	v.devMu.Unlock()
	err = v.ingress.repair(stale)
	v.devMu.Lock()
	if err != nil {
		return nil, fmt.Errorf("restore ingress before attaching %s: %w", name, err)
	}
	return v.attachOnceLocked(name, mode)
}

func (i *deviceIngress) repair(s *staleIngress) error {
	mu := i.mgr.MutationLock()
	mu.Lock()
	defer mu.Unlock()
	port, stale, err := i.inspect(s)
	if err != nil || !stale {
		return err
	}
	return i.mgr.ReconcileDevice(s.index, port, i.resolve, i.prog)
}
