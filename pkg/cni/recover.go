package cni

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// daemonWait is how long after the plugin first found vinberod unreachable
// a DEL still waits for it to answer: long enough for a restart. Every DEL
// of one outage waits for the same deadline, whether DELs run at once or
// one after the other. Tests shorten it.
var daemonWait = 10 * time.Second

// outageGap ends an outage: when a command begins this long after the last
// command that found vinberod unreachable, and finds it unreachable too, it
// begins a new outage. DELs of pods deleted together begin within
// milliseconds of each other, so they stay in one outage; vinberod back in
// between and down again is a new one, even when no command reached it
// meanwhile to end the first.
var outageGap = 2 * time.Second

// outageProbe is the least time a command in an outage gives its vinberod
// calls (an ADD's wiring, a teardown's first try) when the outage's
// deadline has passed or is closer: a vinberod that is back answers within
// it, a hung one does not hold every later command for its RPC timeouts.
// Tests shorten it.
var outageProbe = time.Second

// sweepInterval is how often ADD and DEL look for attachments whose pod is
// gone without a DEL (sweepOrphans). Tests change it.
var sweepInterval = 10 * time.Second

// sweepBudget bounds one sweep, its IPAM DELs and vinberod calls included:
// the command that sweeps has done its own work, and its runtime still waits
// for the result. What is left waits for the next sweep. Tests shorten it.
var sweepBudget = 5 * time.Second

// sweepAsk bounds the vinberod calls of one record in a sweep. Tests shorten
// it.
var sweepAsk = 2 * time.Second

const (
	// unreachableMarker holds when the current vinberod outage began and
	// when vinberod was last found unreachable, as two Unix times in
	// nanoseconds. An L3 teardown that goes on without vinberod writes it
	// (teardownWithoutDaemon); a successful ADD, and an L3 teardown or CHECK
	// that gets an answer from vinberod, removes it. L2 teardowns and
	// CHECKs leave it alone.
	unreachableMarker = ".daemon-unreachable"
	// sweptMarker's mtime is when the last sweep ran.
	sweptMarker = ".swept"
)

func warnf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "vinbero: "+format+"\n", args...)
}

// unreachableSince records that vinberod was unreachable from tried until
// now and returns when the outage began. A command that took its attachment
// lock more than outageGap after the last finding starts a new outage at
// tried. A slow IPAM ADD or a hung RPC must not end the outage.
//
// Commands sample now before taking the marker lock, so findings can arrive
// out of order. Keep the latest finding and treat only a backward step
// larger than outageGap as a clock reset.
func (s *Store) unreachableSince(tried, now time.Time) time.Time {
	start := tried
	err := s.withMarkerLock(func() error {
		if ongoing, last, ok := s.ongoingOutage(now); ok {
			start = ongoing
			if !now.After(last) {
				return nil
			}
		}
		s.writeOutage(start, now)
		return nil
	})
	if err != nil {
		warnf("record the vinberod outage: %v", err)
	}
	return start
}

// ongoingOutage returns the start and latest finding of the outage, if
// the command began during one (see unreachableSince).
func (s *Store) ongoingOutage(t time.Time) (time.Time, time.Time, bool) {
	start, last, ok := s.readOutage()
	began := t
	if !s.lockedAt.IsZero() && s.lockedAt.Before(t) {
		began = s.lockedAt
	}
	if !ok || last.Sub(t) > outageGap || start.After(last) || began.Sub(last) > outageGap {
		return time.Time{}, time.Time{}, false
	}
	return start, last, true
}

// outageContext bounds the vinberod calls a command makes from t, if the
// command began during an outage: by the outage's deadline, but never to
// less than outageProbe from t. Otherwise ctx is returned as it is, and
// each RPC has its own timeout.
func (s *Store) outageContext(ctx context.Context, t time.Time) (context.Context, context.CancelFunc) {
	start, _, ok := s.ongoingOutage(t)
	if !ok {
		return ctx, func() {}
	}
	deadline := start.Add(daemonWait)
	if probe := t.Add(outageProbe); deadline.Before(probe) {
		deadline = probe
	}
	return context.WithDeadline(ctx, deadline)
}

// stillUnreachable records that vinberod was unreachable at t, in the
// outage unreachableSince began.
func (s *Store) stillUnreachable(t time.Time) {
	err := s.withMarkerLock(func() error {
		if start, last, ok := s.readOutage(); ok && !start.After(t) && t.After(last) {
			s.writeOutage(start, t)
		}
		return nil
	})
	if err != nil {
		warnf("record the vinberod outage: %v", err)
	}
}

func (s *Store) readOutage() (start, last time.Time, ok bool) {
	data, err := os.ReadFile(filepath.Join(s.Dir, unreachableMarker))
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	var startNs, lastNs int64
	if _, err := fmt.Sscan(string(data), &startNs, &lastNs); err != nil {
		return time.Time{}, time.Time{}, false
	}
	return time.Unix(0, startNs), time.Unix(0, lastNs), true
}

// writeOutage replaces the marker in one rename, so a command reading it
// without the marker lock (ongoingOutage) sees the old or the new content.
// Callers hold the marker lock.
func (s *Store) writeOutage(start, last time.Time) {
	p := filepath.Join(s.Dir, unreachableMarker)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, fmt.Appendf(nil, "%d %d\n", start.UnixNano(), last.UnixNano()), 0o600); err != nil {
		warnf("record the vinberod outage in %s: %v", p, err)
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		warnf("record the vinberod outage in %s: %v", p, err)
	}
}

// reachable ends the outage: vinberod answered calls made from since on.
// A finding of an unreachable vinberod after since is newer than that
// answer (another command found vinberod gone meanwhile) and keeps the
// outage. Without a marker (the common case) it takes no lock.
func (s *Store) reachable(since time.Time) {
	p := filepath.Join(s.Dir, unreachableMarker)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return
	}
	err := s.withMarkerLock(func() error {
		if _, last, ok := s.readOutage(); ok && last.After(since) {
			return nil
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
	if err != nil {
		warnf("remove %s: %v", p, err)
	}
}

// sweepDue reports whether the last sweep is interval or more before t (or
// after t: the clock was set back), and if so records t as this sweep's
// time. Concurrent commands agree under the marker lock, so one of them
// sweeps. Without a due sweep (the common case) it takes no lock.
func (s *Store) sweepDue(t time.Time, interval time.Duration) bool {
	p := filepath.Join(s.Dir, sweptMarker)
	recent := func() bool {
		st, err := os.Stat(p)
		return err == nil && !st.ModTime().After(t) && t.Sub(st.ModTime()) < interval
	}
	if recent() {
		return false
	}
	due := false
	err := s.withMarkerLock(func() error {
		if recent() {
			return nil
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			return err
		}
		_ = os.Chtimes(p, t, t)
		due = true
		return nil
	})
	if err != nil {
		warnf("record the sweep in %s: %v", p, err)
	}
	return due
}

// List returns the records in the directory. A file that cannot be read,
// does not decode, or is not named after the attachment it records, is
// skipped with a warning: the sweep cannot undo it. Its pod's DEL undoes an
// attachment whose file does not decode, or records another one, as one
// without a record, and fails on a file it cannot read.
func (s *Store) List() ([]Attachment, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var out []Attachment
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		a, err := s.readListed(name)
		if err != nil {
			warnf("sweep skips %s: %v", filepath.Join(s.Dir, name), err)
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

// readListed reads the record file name of the directory, which must be
// named after the attachment it records.
func (s *Store) readListed(name string) (Attachment, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, name))
	if err != nil {
		return Attachment{}, err
	}
	var a Attachment
	if err := json.Unmarshal(data, &a); err != nil {
		return Attachment{}, fmt.Errorf("%w: %v", errCorruptRecord, err)
	}
	if err := checkKey(a.ContainerID, a.IfName); err != nil {
		return Attachment{}, err
	}
	if s.path(a.ContainerID, a.IfName) != filepath.Join(s.Dir, name) {
		return Attachment{}, fmt.Errorf("records container %s interface %s, not the attachment the file is named after", a.ContainerID, a.IfName)
	}
	if err := a.checkNames(a.ContainerID, a.IfName); err != nil {
		return Attachment{}, err
	}
	return a, nil
}

// vethMayGoFirst reports whether the veth and the address may go before
// vinberod has removed the AC, because vinberod removes the AC itself once
// the veth is gone (VrfAcAdd remove_with_interface). That holds for a record
// this plugin wrote, unless vinberod answered that it keeps the AC. A
// record of an older plugin (no Conf) keeps the veth until the AC is gone.
func (a Attachment) vethMayGoFirst() bool {
	return len(a.Conf) > 0 && !a.DaemonKeepsAC
}

// needsDaemon reports whether undoing the attachment, whose veth is gone,
// needs vinberod's answer.
func (a Attachment) needsDaemon() bool {
	return !a.neverWired() && (a.isL2() || !a.vethMayGoFirst())
}

// releaseVethAndAddress deletes the veth and then releases the address. A
// veth that could not be deleted keeps its address: the pod may still
// use it, and a record kept for a retry is not swept while the veth is
// there.
func (p *Plugin) releaseVethAndAddress(ctx context.Context, a Attachment, u undo) error {
	if err := p.Net.DeleteVeth(a.HostVeth); err != nil {
		return err
	}
	return p.IPAM.Del(ctx, u.ipamType, u.conf, u.owner)
}

// releaseDaemon takes the attachment off the data plane and out of the VRF
// in vinberod.
func releaseDaemon(ctx context.Context, daemon Daemon, a Attachment) (detachErr, acErr error) {
	detachErr = daemon.DetachDevice(ctx, a.HostVeth)
	acErr = daemon.RemoveAC(ctx, a.VRF, a.HostVeth)
	return detachErr, acErr
}

// teardownWithoutDaemon finishes a teardown vinberod did not answer for
// (daemonErr), which began at started. The veth, with the pod's interface,
// and the address go first. A DEL (u.wait) then waits for vinberod to take
// the attachment off the data plane and out of the VRF, until daemonWait
// after the outage began. Without an answer the record goes anyway:
// vinberod removes the AC once it finds the veth gone and forgets the
// attachment of a deleted interface. If vinberod answers with an error, the
// record stays for a retry, as for any failed step. errs are the errors of
// the steps before. It reports whether vinberod never answered.
func (p *Plugin) teardownWithoutDaemon(ctx context.Context, daemon Daemon, store *Store, a Attachment, u undo, started time.Time, daemonErr error, errs []error) (bool, error) {
	since := started
	if u.asks() {
		since = store.unreachableSince(started, time.Now())
	}
	errs = append(errs, p.releaseVethAndAddress(ctx, a, u))
	if err := errors.Join(errs...); err != nil {
		// The outage goes on for the commands after this one, however
		// long the deletions took.
		if u.asks() {
			store.stillUnreachable(time.Now())
		}
		return false, errors.Join(err, daemonErr)
	}
	err, tried := daemonErr, started
	if u.wait {
		tried, err = waitForDaemon(ctx, daemon, a, since.Add(daemonWait), err, started)
	}
	switch {
	case err == nil:
		store.reachable(tried)
	case !daemonUnreachable(err):
		store.reachable(tried) // vinberod answered: the outage is over
		return false, err
	default:
		if u.asks() {
			store.stillUnreachable(time.Now())
		}
		warnf("vinberod did not answer; container %s interface %s is undone without it, and vinberod removes the AC of %s once it finds the veth gone: %v",
			a.ContainerID, a.IfName, a.HostVeth, err)
	}
	return err != nil, store.Delete(a.ContainerID, a.IfName)
}

// waitForDaemon retries the vinberod part of a teardown until vinberod
// answers or deadline passes, and returns when the try that gave the last
// error began (tried for the first try's) and that error.
func waitForDaemon(ctx context.Context, daemon Daemon, a Attachment, deadline time.Time, err error, tried time.Time) (time.Time, error) {
	for delay := 50 * time.Millisecond; daemonUnreachable(err); delay = min(2*delay, time.Second) {
		left := time.Until(deadline)
		if left <= 0 {
			return tried, err
		}
		time.Sleep(min(delay, left))
		tried = time.Now()
		rctx, cancel := context.WithDeadline(ctx, deadline)
		detachErr, acErr := releaseDaemon(rctx, daemon, a)
		cancel()
		err = errors.Join(detachErr, acErr)
	}
	return tried, err
}

// sweepOrphans undoes, at most every sweepInterval, the attachments in the
// directory whose host veth is gone. The veth pair goes with the pod's
// network namespace, so their pod is gone and its DEL never came: the
// runtime crashed, the node restarted, or the DEL was lost on the way. A
// candidate is undone under its own attachment lock, taken without waiting
// (sweepOne): an attachment whose command is running, an ADD between
// writing its record and creating its veth among them, is left to that
// command. The command's own attachment (selfID, selfIf) is the command's
// to undo, and a record of an older plugin has no network configuration to
// release its address with; both are left alone. vinberod is the command's
// (daemon), not the one at the recorded server: a node has one, and the
// operator may have moved its address since the record was written.
//
// A sweep ends after sweepBudget. Each record gives vinberod sweepAsk to
// answer; once it did not, the rest of the sweep does not ask it again
// (undo.ask) and leaves the records that need its answer to the next
// one. The sweep starts at a random record, so one that uses up the budget
// every time does not keep the others from being undone. It returns how
// many it undid.
func (p *Plugin) sweepOrphans(ctx context.Context, store *Store, daemon Daemon, selfID, selfIf string) int {
	ctx, cancel := context.WithTimeout(ctx, sweepBudget)
	defer cancel()
	if !store.sweepDue(time.Now(), sweepInterval) {
		return 0
	}
	recs, err := store.List()
	if err != nil {
		warnf("sweep %s: %v", store.Dir, err)
		return 0
	}
	links, err := p.Net.HostLinks()
	if err != nil {
		warnf("sweep %s: %v", store.Dir, err)
		return 0
	}
	rand.Shuffle(len(recs), func(i, j int) { recs[i], recs[j] = recs[j], recs[i] })
	n, ask := 0, sweepAsk
	for _, a := range recs {
		if ctx.Err() != nil {
			warnf("sweep %s: out of time, the rest is left to the next sweep", store.Dir)
			break
		}
		if (a.ContainerID == selfID && a.IfName == selfIf) || len(a.Conf) == 0 || a.HostVeth == "" {
			continue
		}
		if _, ok := links[a.HostVeth]; ok {
			continue
		}
		if ask < 0 && a.needsDaemon() {
			continue
		}
		undone, unreachable, err := p.sweepOne(ctx, store, daemon, a.ContainerID, a.IfName, ask)
		if unreachable {
			ask = -1
		}
		if err != nil {
			warnf("undo container %s interface %s, whose veth %s is gone: %v", a.ContainerID, a.IfName, a.HostVeth, err)
			continue
		}
		if undone {
			n++
		}
	}
	return n
}

// sweepOne undoes one candidate of the sweep under its attachment lock, if
// no command holds that lock, and if the record is still there and its
// host veth still gone once the lock is held. It reports whether it undid
// it, and whether vinberod did not answer (ask: undo.ask).
func (p *Plugin) sweepOne(ctx context.Context, store *Store, daemon Daemon, containerID, ifName string, ask time.Duration) (undone, unreachable bool, err error) {
	lock, err := store.tryLockAttachment(containerID, ifName)
	if errors.Is(err, errLockBusy) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer store.releaseAttachment(lock, containerID, ifName)
	a, ok, err := store.Get(containerID, ifName)
	if err != nil || !ok || len(a.Conf) == 0 {
		return false, false, err
	}
	links, err := p.Net.HostLinks()
	if err != nil {
		return false, false, err
	}
	if _, ok := links[a.HostVeth]; ok {
		return false, false, nil
	}
	unreachable, err = p.undoOrphan(withHeldLock(ctx, lock), store, daemon, a, ask)
	return true, unreachable, err
}

// undoOrphan undoes an attachment with the network configuration and
// CNI_ARGS its ADD recorded, as its DEL would have, without waiting for an
// unreachable vinberod (daemon, the command's), and reports whether it was.
func (p *Plugin) undoOrphan(ctx context.Context, store *Store, daemon Daemon, a Attachment, ask time.Duration) (bool, error) {
	conf, err := ParseTeardownConf(a.Conf)
	if err != nil {
		return false, fmt.Errorf("recorded network configuration: %w", err)
	}
	u := undo{
		ipamType: conf.IPAM.Type,
		conf:     a.Conf,
		ask:      ask,
		owner:    Owner{ContainerID: a.ContainerID, IfName: a.IfName, Args: a.CNIArgs},
	}
	if err := u.check(); err != nil {
		return false, fmt.Errorf("recorded network configuration: %w", err)
	}
	unreachable, err := p.teardown(ctx, daemon, store, a, u)
	return unreachable || daemonUnreachable(err), err
}
