package cni

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// unboundVRF marks a VRF this plugin created for a binding that has not been
// made yet. An ADD whose binding vinberod did not answer for (it timed out,
// or the plugin was killed between VrfCreate and VrfBgpBind) leaves the VRF
// with its tableId, and the next ADD finds it there: the mark tells that ADD
// the VRF is still the plugin's to delete when vinberod refuses the binding.
// One file per VRF name in the directory, read and written under the node
// lock. Boot is the kernel's boot ID: ifindexes start again at a node
// restart, so the ifindex tells the device apart only within one boot.
type unboundVRF struct {
	VRF     string `json:"vrf"`
	TableID uint32 `json:"tableId"`
	Ifindex uint32 `json:"ifindex"`
	Boot    string `json:"boot"`
}

// bootID returns the kernel's boot ID ("" if it cannot be read: a mark
// without one then matches none written with one). Tests replace it.
var bootID = func() string {
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(id))
}

func (s *Store) unboundPath(vrf string) string {
	return filepath.Join(s.Dir, ".unbound-vrf-"+vrf)
}

// unboundTmpPath is where markUnbound writes the mark before the rename: a
// name no VRF's mark has.
func (s *Store) unboundTmpPath(vrf string) string {
	return filepath.Join(s.Dir, ".tmp-unbound-vrf-"+vrf)
}

// markUnbound records that the plugin created the VRF with the device
// ifindex on the table, before it asks for the binding.
func (s *Store) markUnbound(m unboundVRF) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := s.unboundTmpPath(m.VRF)
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.unboundPath(m.VRF)); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

// unbound reports whether the VRF carries the mark for the device ifindex on
// the table, of this boot. A mark of another device, table or boot is of a
// VRF made again since (by the operator, or by vinberod after a node
// restart): not the one this plugin created, so the mark goes, and so does
// one that does not decode.
func (s *Store) unbound(vrf string, tableID, ifindex uint32) bool {
	data, err := os.ReadFile(s.unboundPath(vrf))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	var m unboundVRF
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	if err != nil {
		warnf("unbound vrf mark %s: %v", s.unboundPath(vrf), err)
	}
	if err != nil || m.VRF != vrf || m.TableID != tableID || m.Ifindex != ifindex || m.Boot != bootID() {
		s.forgetUnbound(vrf)
		return false
	}
	return true
}

// forgetUnbound drops the VRF's mark; a missing one is gone already.
func (s *Store) forgetUnbound(vrf string) {
	if err := os.Remove(s.unboundPath(vrf)); err != nil && !errors.Is(err, os.ErrNotExist) {
		warnf("unbound vrf mark %s: %v", s.unboundPath(vrf), err)
	}
}

// forgetBound drops the mark of a VRF an ADD found bound without the node
// lock: a binding vinberod made after the plugin stopped waiting for it, or
// one somebody else made. It takes the node lock only when there is a mark,
// and only if no other command holds it: the holder may be waiting for a
// slow vinberod, which this ADD, done with vinberod, does not wait for. A
// mark left here goes with a later ADD.
func (s *Store) forgetBound(ctx context.Context, vrf string) {
	if _, err := os.Stat(s.unboundPath(vrf)); errors.Is(err, os.ErrNotExist) {
		return
	}
	f, err := s.flockFile(ctx, nodeLockFile, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, errLockBusy) {
		return
	}
	if err != nil {
		warnf("unbound vrf mark %s: %v", s.unboundPath(vrf), err)
		return
	}
	defer func() { _ = f.Close() }()
	s.forgetUnbound(vrf)
}

// settleBinding finishes makeVRF after vinberod's answer to the binding
// (bindErr). A VRF made here (madeHere) or marked unbound whose binding
// vinberod refused is deleted again if it has no ports: it would keep the
// tableId of a configuration that never worked, and refuse the corrected
// one. Without an answer the mark stays, since vinberod may have made the
// binding; once the VRF has a binding, the configured one or another, the
// mark goes: a VRF that was bound is not the plugin's to delete.
func (p *Plugin) settleBinding(ctx context.Context, daemon Daemon, store *Store, conf *NetConf, ifindex uint32, madeHere bool, bindErr error) {
	switch {
	case daemonUnreachable(bindErr):
		return
	case bindErr == nil || hasBinding(bindErr):
		store.forgetUnbound(conf.VRF)
		return
	case !madeHere && !store.unbound(conf.VRF, conf.TableID, ifindex):
		return
	}
	// vinberod just answered: what is left of ctx does not matter.
	if err := p.deleteUnusedVRF(context.WithoutCancel(ctx), daemon, conf, ifindex); err != nil {
		warnf("vrf %s, created for a binding vinberod refused, stays: %v", conf.VRF, err)
		return
	}
	store.forgetUnbound(conf.VRF)
}

// markMade marks the VRF the plugin just created for a binding. Without the
// mark a refusal in a later ADD leaves the VRF, as before the mark existed,
// so a failure to write it is only a warning.
func markMade(store *Store, conf *NetConf, ifindex uint32) {
	if err := store.markUnbound(unboundVRF{VRF: conf.VRF, TableID: conf.TableID, Ifindex: ifindex, Boot: bootID()}); err != nil {
		warnf("mark vrf %s as created and not yet bound: %v", conf.VRF, err)
	}
}
