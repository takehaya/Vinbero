package cni

import (
	"context"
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
// What several attachments share is guarded by two locks of the directory,
// held only around it. The node lock (withNodeLock) is for making a VRF or
// a binding that a check without a lock found missing: a check, then a
// create or a bind that would otherwise race. Its holder may wait for
// vinberod. The marker lock (withMarkerLock) is for the outage and sweep
// markers; its holder only reads and writes small files, so a command that
// undoes an attachment never waits behind another command's RPC. A command
// takes them only while it holds its attachment lock, never the other way
// round, and never one while it holds the other. The sweep takes other
// attachments' locks without waiting (tryLockAttachment), so it cannot
// deadlock with them. Waiting for a lock ends after lockWait with an error,
// and for the marker lock after markerWait with a warning.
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
	markerLockFile = ".marker.lock"
)

// lockWait is how long a command waits for a lock before it fails: less
// than the kubelet waits for a sandbox, so the command still reports what it
// waited for. Tests shorten it.
var lockWait = time.Minute

// markerWait is how long a command waits for the marker lock, whose holder
// only reads and writes small files, before it goes on without the markers.
// Tests shorten it.
var markerWait = time.Second

// attachmentLock is a held attachment lock and the shared .lock under it.
type attachmentLock struct {
	f      *os.File
	path   string
	compat *os.File
}

// errLockBusy: another command holds the lock.
var errLockBusy = errors.New("held by another command")

func (s *Store) lockPath(containerID, ifName string) string {
	return filepath.Join(s.Dir, "locks", containerID+"_"+ifName+".lock")
}

// LockAttachment takes .lock shared and then the attachment's lock, waiting
// (lockWait) while an older plugin's command or another command of the
// attachment holds them, and records when the command began (lockedAt).
func (s *Store) LockAttachment(containerID, ifName string) (*attachmentLock, error) {
	if err := checkKey(containerID, ifName); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), lockWait)
	defer cancel()
	compat, err := s.flockFile(ctx, compatLockFile, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	l, err := s.lockAttachment(ctx, containerID, ifName, unix.LOCK_EX)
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
	return s.lockAttachment(context.Background(), containerID, ifName, unix.LOCK_EX|unix.LOCK_NB)
}

func (s *Store) lockAttachment(ctx context.Context, containerID, ifName string, how int) (*attachmentLock, error) {
	if err := checkKey(containerID, ifName); err != nil {
		return nil, err
	}
	path := s.lockPath(containerID, ifName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		if err := flock(ctx, f, how); err != nil {
			return nil, err
		}
		// A command that is done with an attachment removes its lock file
		// before it lets go (releaseAttachment). A lock taken on the
		// removed file guards nothing: open the path again.
		same, err := sameFile(f, path)
		if same {
			return &attachmentLock{f: f, path: path}, nil
		}
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
	}
}

// sameFile reports whether path still names the open file f.
func sameFile(f *os.File, path string) (bool, error) {
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	pi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && os.SameFile(fi, pi), err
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

// withNodeLock runs fn holding the directory's node lock. It waits for the
// lock until ctx ends, if that is before lockWait.
func (s *Store) withNodeLock(ctx context.Context, fn func() error) error {
	return s.withLock(ctx, nodeLockFile, fn)
}

// withMarkerLock runs fn holding the directory's marker lock.
func (s *Store) withMarkerLock(fn func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), markerWait)
	defer cancel()
	return s.withLock(ctx, markerLockFile, fn)
}

func (s *Store) withLock(ctx context.Context, name string, fn func() error) error {
	f, err := s.flockFile(ctx, name, unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return fn()
}

// flockFile opens a lock file of the directory and flocks it (how).
func (s *Store) flockFile(ctx context.Context, name string, how int) (*os.File, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", s.Dir, err)
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := flock(ctx, f, how); err != nil {
		return nil, err
	}
	return f, nil
}

// flock locks f (how), waiting until ctx ends but at most lockWait. On an
// error it closes f: errLockBusy for a lock held by another command, when
// how has LOCK_NB or the wait is over.
func flock(ctx context.Context, f *os.File, how int) error {
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	start := time.Now()
	for delay := time.Millisecond; ; delay = min(2*delay, 50*time.Millisecond) {
		err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			_ = f.Close()
			return fmt.Errorf("lock %s: %w", f.Name(), err)
		}
		if how&unix.LOCK_NB != 0 {
			_ = f.Close()
			return errLockBusy
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			_ = f.Close()
			return fmt.Errorf("lock %s: %w after waiting %v", f.Name(), errLockBusy, time.Since(start).Round(time.Millisecond))
		}
	}
}
