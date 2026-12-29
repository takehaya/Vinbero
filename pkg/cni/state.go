package cni

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Attachment records what ADD set up for one {container, interface}, so DEL
// can undo it after the pod's network namespace or the network
// configuration it was created with is gone.
type Attachment struct {
	ContainerID string `json:"containerId"`
	IfName      string `json:"ifName"`
	Network     string `json:"network"`
	// Mode is the attachment mode ("l2"; empty means the default "l3").
	// A record an older plugin wrote has no mode field, so it reads as L3
	// and DEL/CHECK keep working.
	Mode    string `json:"mode,omitempty"`
	VRF     string `json:"vrf"`
	TableID uint32 `json:"tableId"`
	// Bridge and BdID are the bridge domain in L2 mode.
	Bridge   string `json:"bridge,omitempty"`
	BdID     uint32 `json:"bdId,omitempty"`
	HostVeth string `json:"hostVeth"`
	// HostIfindex identifies the L2 port even if its MAC changes. Older
	// records have only the host MAC, or just the name.
	HostIfindex int `json:"hostIfindex,omitempty"`
	// Address is the pod address with the prefix length IPAM handed out. In
	// L3 mode the pod interface carries it as a /32; in L2 mode it carries
	// the whole prefix on-link.
	Address netip.Prefix `json:"address,omitzero"`
	PodMAC  string       `json:"podMac,omitempty"`
	HostMAC string       `json:"hostMac,omitempty"`
	// Conf is the network configuration ADD ran with, and CNIArgs its
	// CNI_ARGS: what undoing the attachment without its DEL needs (the
	// sweep for attachments whose pod is gone). A record without Conf was
	// written by an older plugin.
	Conf    json.RawMessage `json:"conf,omitempty"`
	CNIArgs string          `json:"cniArgs,omitempty"`
	// DaemonKeepsAC is set when vinberod answered VrfAcAdd without
	// remove_with_interface: it keeps the AC after the veth is gone, so the
	// veth stays until the AC is removed.
	DaemonKeepsAC bool `json:"daemonKeepsAC,omitempty"`
	// Derived is set when a failed DEL without a usable record wrote this one
	// from its command, for the sweep (teardownUnrecorded). A later command
	// derives its own instead of trusting it.
	Derived bool `json:"derived,omitempty"`
}

// isL2 reports whether the record is an L2 attachment.
func (a Attachment) isL2() bool { return a.Mode == ModeL2 }

// Store keeps one JSON file per attachment under a directory.
type Store struct {
	Dir string
	// lockedAt is when LockAttachment returned: when the command began, for
	// telling whether it began during a vinberod outage (unreachableSince).
	lockedAt time.Time
}

func (s *Store) path(containerID, ifName string) string {
	return filepath.Join(s.Dir, containerID+"_"+ifName+".json")
}

func checkKey(containerID, ifName string) error {
	for _, v := range []string{containerID, ifName} {
		if v == "" || strings.ContainsAny(v, "/\x00") || v == "." || v == ".." {
			return fmt.Errorf("invalid attachment key %q", v)
		}
	}
	return nil
}

// checkNames refuses a record of another attachment under this one's name
// (copied by hand), or with a host veth that is not this one's: undoing it
// would take that attachment's veth and lease, or miss the veth that is
// there. Every plugin version derived the name of the veth (vethNames).
func (a Attachment) checkNames(containerID, ifName string) error {
	if a.ContainerID != containerID || a.IfName != ifName {
		return fmt.Errorf("records container %s interface %s", a.ContainerID, a.IfName)
	}
	if host, _ := vethNames(containerID, ifName); a.HostVeth != host {
		return fmt.Errorf("records host veth %q, not %s", a.HostVeth, host)
	}
	return nil
}

// errCorruptRecord is the error of a record file that does not decode: an
// empty or partial file a crash left behind.
var errCorruptRecord = errors.New("attachment record does not decode")

// Get returns the record, or ok=false when there is none. A file that does
// not decode, or records another attachment (checkNames), is an error that wraps
// errCorruptRecord.
func (s *Store) Get(containerID, ifName string) (Attachment, bool, error) {
	if err := checkKey(containerID, ifName); err != nil {
		return Attachment{}, false, err
	}
	data, err := os.ReadFile(s.path(containerID, ifName))
	if errors.Is(err, os.ErrNotExist) {
		return Attachment{}, false, nil
	}
	if err != nil {
		return Attachment{}, false, err
	}
	var a Attachment
	if err := json.Unmarshal(data, &a); err != nil {
		return Attachment{}, false, fmt.Errorf("%w: %s: %v", errCorruptRecord, s.path(containerID, ifName), err)
	}
	if err := a.checkNames(containerID, ifName); err != nil {
		return Attachment{}, false, fmt.Errorf("%w: %s %w", errCorruptRecord, s.path(containerID, ifName), err)
	}
	return a, true, nil
}

// syncFile flushes a file or directory to the disk. Tests replace it: how
// long a shared disk takes is not theirs to measure.
var syncFile = (*os.File).Sync

// Put writes the record atomically and durably: the file reaches the disk
// before the rename, and the rename before Put returns, so a crash leaves
// the old record or the new one, never an empty file.
func (s *Store) Put(a Attachment) error {
	if err := checkKey(a.ContainerID, a.IfName); err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	p := s.path(a.ContainerID, a.IfName)
	tmp := p + ".tmp"
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

// writeSynced writes data to path and flushes it to the disk.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := syncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// syncDir flushes a directory's entries (a rename into it) to the disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = syncFile(d)
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// Delete removes the record; a missing one succeeds.
func (s *Store) Delete(containerID, ifName string) error {
	if err := checkKey(containerID, ifName); err != nil {
		return err
	}
	err := os.Remove(s.path(containerID, ifName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
