package cni

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// captureStderr runs fn with os.Stderr redirected to a file and returns what
// fn wrote there.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	defer func() {
		os.Stderr = old
		_ = f.Close()
	}()
	fn()
	os.Stderr = old
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An outage goes on when the command's start is within outageGap of the last
// finding; otherwise it is a new outage. The command's start is lockedAt when
// it is a real time before now, and now itself otherwise: a zero start (no
// attachment lock was taken) or one after now (the clock was set back).
func TestOngoingOutageUsesTheCommandStart(t *testing.T) {
	const gap = 2 * time.Second
	shortGap(t, gap)
	t0 := time.Now()
	for _, tc := range []struct {
		name     string
		lockedAt time.Time // zero: the command recorded no start
		start    time.Duration
		last     time.Duration
		want     bool
	}{
		{"no command start, a recent finding", time.Time{}, -10 * time.Second, -time.Second, true},
		{"no command start, a finding older than the gap", time.Time{}, -10 * time.Second, -3 * time.Second, false},
		{"no command start, a finding exactly the gap old", time.Time{}, -10 * time.Second, -gap, true},
		{"no command start, a finding just beyond the gap", time.Time{}, -10 * time.Second, -gap - time.Nanosecond, false},
		{"a start before now counts instead of now", t0.Add(-2500 * time.Millisecond), -10 * time.Second, -3 * time.Second, true},
		{"a start after now is ignored", t0.Add(2 * time.Second), -10 * time.Second, -time.Second, true},
		{"a finding ahead by the gap", time.Time{}, -10 * time.Second, gap, true},
		{"clock set back beyond the gap", time.Time{}, -10 * time.Second, gap + time.Nanosecond, false},
		{"an outage start after its last finding", time.Time{}, -time.Second, -2 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Store{Dir: t.TempDir(), lockedAt: tc.lockedAt}
			s.writeOutage(t0.Add(tc.start), t0.Add(tc.last))
			got, _, ok := s.ongoingOutage(t0)
			if ok != tc.want {
				t.Fatalf("ongoingOutage = %v, %v; want ok=%v", got, ok, tc.want)
			}
			if ok && !got.Equal(t0.Add(tc.start)) {
				t.Errorf("ongoingOutage start = %v, want the recorded %v", got, t0.Add(tc.start))
			}
		})
	}

	t.Run("no marker", func(t *testing.T) {
		if _, _, ok := (&Store{Dir: t.TempDir()}).ongoingOutage(t0); ok {
			t.Error("without a marker the command reported an outage")
		}
	})
}

func TestOutOfOrderFindingsKeepExpiredOutage(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	now := time.Now()
	start := now.Add(-daemonWait - time.Second)
	s.writeOutage(start, now.Add(-time.Second))

	// Two DELs take the marker lock in reverse order of their findings.
	older := now.Add(-300 * time.Microsecond)
	s.unreachableSince(now, now)
	if got := s.unreachableSince(older, older); !got.Equal(start) {
		t.Errorf("second DEL uses outage start %v, want %v", got, start)
	}
	s.stillUnreachable(older)
	if _, last, ok := s.readOutage(); !ok || !last.Equal(now) {
		t.Errorf("last finding = %v, want %v", last, now)
	}
	next := now.Add(time.Millisecond)
	ctx, cancel := s.outageContext(t.Context(), next)
	defer cancel()
	if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(next.Add(outageProbe)) {
		t.Errorf("next command deadline = %v, want probe deadline %v", deadline, next.Add(outageProbe))
	}
}

func TestClockResetStartsNewOutage(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	now := time.Now()
	s.writeOutage(now.Add(-daemonWait), now.Add(outageGap+time.Second))
	tried := now.Add(-time.Millisecond)
	if got := s.unreachableSince(tried, now); !got.Equal(tried) {
		t.Errorf("outage start = %v, want %v", got, tried)
	}
	if start, last, ok := s.readOutage(); !ok || !start.Equal(tried) || !last.Equal(now) {
		t.Errorf("marker = (%v, %v), want (%v, %v)", start, last, tried, now)
	}
}

// A sweep is due once per interval, and the recorded time can be ahead of
// now when the clock was set back.
func TestSweepDue(t *testing.T) {
	t0 := time.Now()
	s := &Store{Dir: t.TempDir()}
	if due := s.sweepDue(t0, time.Hour); !due {
		t.Fatal("the first sweep is not due")
	}
	if due := s.sweepDue(t0, time.Hour); due {
		t.Error("a second sweep within the interval is due")
	}
	if due := s.sweepDue(t0.Add(2*time.Hour), time.Hour); !due {
		t.Error("a sweep after the interval is not due")
	}
	if due := s.sweepDue(t0.Add(-time.Hour), time.Hour); !due {
		t.Error("a sweep with the clock set back is not due")
	}
}

// A sweep whose time could not be recorded is not due: the sweep did not
// run, and the next command must try again. It warns.
func TestSweepDueWriteFailure(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, sweptMarker)
	if err := os.Mkdir(marker, 0o700); err != nil { // so writing the marker fails
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(marker, old, old); err != nil {
		t.Fatal(err)
	}
	s := &Store{Dir: dir}
	var due bool
	out := captureStderr(t, func() { due = s.sweepDue(time.Now(), time.Minute) })
	if due {
		t.Error("a sweep whose record could not be written reported due")
	}
	if !strings.Contains(out, "record the sweep") {
		t.Errorf("no warning for the failed record: %q", out)
	}
}

// A successful sweep records its time quietly.
func TestSweepDueRecordsWithoutWarning(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	var due bool
	out := captureStderr(t, func() { due = s.sweepDue(time.Now(), time.Hour) })
	if !due {
		t.Fatal("the first sweep is not due")
	}
	if out != "" {
		t.Errorf("a successful sweep warned: %q", out)
	}
}

// A sweep another command recorded while this command waited for the marker
// lock is not repeated.
func TestSweepDueDoesNotRepeatASweepRecordedWhileWaiting(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	t0 := time.Now()
	locked, release, holding := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		_ = s.withMarkerLock(func() error {
			close(locked)
			<-release
			return nil
		})
		close(holding)
	}()
	<-locked
	done := make(chan bool, 1)
	go func() { done <- s.sweepDue(t0, time.Hour) }()
	// The command holding the marker lock records its sweep.
	marker := filepath.Join(s.Dir, sweptMarker)
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(marker, t0, t0); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-holding
	if due := <-done; due {
		t.Error("swept again although another command recorded a sweep")
	}
}

// An unrecordable outage warns and still reports when the command began; a
// recorded one is quiet.
func TestUnreachableSinceWarnsOnlyOnFailure(t *testing.T) {
	tried, now := time.Now().Add(-time.Second), time.Now()
	if out := captureStderr(t, func() {
		if got := (&Store{Dir: t.TempDir()}).unreachableSince(tried, now); !got.Equal(tried) {
			t.Errorf("unreachableSince start = %v, want %v", got, tried)
		}
	}); out != "" {
		t.Errorf("a recorded outage warned: %q", out)
	}

	// A regular file as the store directory: the marker lock cannot be taken.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Store{Dir: file}
	var got time.Time
	out := captureStderr(t, func() { got = s.unreachableSince(tried, now) })
	if !got.Equal(tried) {
		t.Errorf("unreachableSince start = %v, want the command's %v", got, tried)
	}
	if !strings.Contains(out, "record the vinberod outage") {
		t.Errorf("no warning for the failed record: %q", out)
	}
}

// A record whose command holds its attachment lock is neither undone nor
// counted by the sweep; once the lock is free the next sweep undoes it.
func TestSweepOneLeavesABusyAttachment(t *testing.T) {
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	delete(r.links, host) // the pod's network namespace went with its veth
	s := &Store{Dir: dir}
	lock, err := s.LockAttachment("c1", "net1")
	if err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if n := p.sweepOrphans(context.Background(), s, p.Daemon(""), "self", "net1"); n != 0 {
		t.Errorf("the sweep counted %d undone attachments while the command held the lock", n)
	}
	if len(r.calls) != 0 {
		t.Errorf("the sweep called %v while the command held the lock", r.calls)
	}
	if _, ok, _ := s.Get("c1", "net1"); !ok {
		t.Fatal("the sweep dropped a record whose command held the lock")
	}
	s.releaseAttachment(lock, "c1", "net1")
	if n := p.sweepOrphans(context.Background(), s, p.Daemon(""), "self", "net1"); n != 1 {
		t.Errorf("the sweep after the lock was free undid %d attachments, want 1", n)
	}
	if _, ok, _ := s.Get("c1", "net1"); ok {
		t.Error("the record stayed after the sweep")
	}
}
