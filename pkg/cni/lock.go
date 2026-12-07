package cni

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// Locking. A command holds the lock of its own attachment ({container ID,
// interface}) from the start to the end, so two commands for one attachment
// never interleave: the record, the veth, the address and vinberod's state
// of that attachment change under it. Commands for other attachments go on
// meanwhile, IPAM and vinberod RPCs included: IPAM plugins handle
// concurrent commands (runtimes call CNI for different pods at once), and
// vinberod serializes its RPCs.
//
// What several attachments share is guarded by the directory's node lock,
// held only around it (withNodeLock): making sure of the VRF and its
// binding (a check, then a create or a bind that would otherwise race),
// the L2 bridge domain and its hardening, and the outage and sweep markers.
// A command takes the node lock only while it holds its attachment lock,
// never the other way round, and never takes the node lock twice. The sweep
// takes other attachments' locks without waiting (tryLockAttachment), so it
// cannot deadlock with them.
//
// An older plugin holds the directory's .lock exclusively for its whole
// command and knows nothing of attachment locks. A command holds .lock
// shared for its whole command (before its attachment lock), so commands
// of this plugin run at once but never at once with an older one's, while
// both are on a node during an upgrade. The node lock is a file of its own,
// .node.lock: a command holding .lock shared cannot also take it
// exclusively.

const (
	compatLockFile = ".lock"
	nodeLockFile   = ".node.lock"
)

// attachmentLock is a held attachment lock and the shared .lock under it.
type attachmentLock struct {
	f      *os.File
	path   string
	compat *os.File
}

// errLockBusy: another command holds the attachment lock.
var errLockBusy = errors.New("attachment lock is held")

func (s *Store) lockPath(containerID, ifName string) string {
	return filepath.Join(s.Dir, "locks", containerID+"_"+ifName+".lock")
}

// LockAttachment takes .lock shared and then the attachment's lock, waiting
// while an older plugin's command or another command of the attachment
// holds them, and records when the command began (lockedAt).
func (s *Store) LockAttachment(containerID, ifName string) (*attachmentLock, error) {
	if err := checkKey(containerID, ifName); err != nil {
		return nil, err
	}
	compat, err := s.flockFile(compatLockFile, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	l, err := s.lockAttachment(containerID, ifName, true)
	if err != nil {
		_ = compat.Close()
		return nil, err
	}
	l.compat = compat
	s.lockedAt = time.Now()
	return l, nil
}

// tryLockAttachment takes the attachment's lock if no command holds it;
// errLockBusy otherwise.
func (s *Store) tryLockAttachment(containerID, ifName string) (*attachmentLock, error) {
	return s.lockAttachment(containerID, ifName, false)
}

func (s *Store) lockAttachment(containerID, ifName string, wait bool) (*attachmentLock, error) {
	if err := checkKey(containerID, ifName); err != nil {
		return nil, err
	}
	path := s.lockPath(containerID, ifName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	how := unix.LOCK_EX
	if !wait {
		how |= unix.LOCK_NB
	}
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		if err := unix.Flock(int(f.Fd()), how); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) {
				return nil, errLockBusy
			}
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		// A command that is done with an attachment removes its lock file
		// before it lets go (releaseAttachment). A lock taken on the
		// removed file guards nothing: open the path again.
		if sameFile(f, path) {
			return &attachmentLock{f: f, path: path}, nil
		}
		_ = f.Close()
	}
}

func sameFile(f *os.File, path string) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	pi, err := os.Stat(path)
	return err == nil && os.SameFile(fi, pi)
}

// releaseAttachment lets go of the attachment's lock. When the attachment
// has no record any more, its lock file is removed first, so the locks
// directory holds one file per attachment that exists. It must be the last
// thing the command does with the attachment: a command that opens the path
// after the removal locks a new file at once.
func (s *Store) releaseAttachment(l *attachmentLock, containerID, ifName string) {
	if _, ok, err := s.Get(containerID, ifName); err == nil && !ok {
		if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			warnf("remove %s: %v", l.path, err)
		}
	}
	_ = l.f.Close()
	if l.compat != nil {
		_ = l.compat.Close()
	}
}

// withNodeLock runs fn holding the directory's node lock.
func (s *Store) withNodeLock(fn func() error) error {
	f, err := s.flockFile(nodeLockFile, unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return fn()
}

// flockFile opens a lock file of the directory and flocks it (how).
func (s *Store) flockFile(name string, how int) (*os.File, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", s.Dir, err)
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	return f, nil
}
