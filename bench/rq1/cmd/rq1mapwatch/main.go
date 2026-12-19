//go:build bench

// Command rq1mapwatch reads a running vinberod's headend tables without
// writing them, through the daemon's own map file descriptors.
//
// It reads headend_v4_map and headend_v6_map of every VRF, which also hold
// the MUP downlink entries a composition plugin builds, and resolves the
// ECMP group an entry references to the members the data plane forwards to.
// The MUP uplink tables are not read.
//
//	snapshot  read once and print the entries as JSON
//	watch     poll and append every change as JSONL; with -expected, also
//	          report when the tables first match an expected set
//	wait      poll until the tables match an expected set, then exit
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	matched := true
	switch os.Args[1] {
	case "snapshot":
		err = runSnapshot(os.Args[2:])
	case "watch":
		_, err = runWatch(ctx, os.Args[2:], false)
	case "wait":
		matched, err = runWatch(ctx, os.Args[2:], true)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rq1mapwatch:", err)
		os.Exit(1)
	}
	if !matched {
		os.Exit(3)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  rq1mapwatch snapshot -pid PID [-out FILE]
  rq1mapwatch watch -pid PID -log FILE [-interval 1ms] [-stop-file FILE] [-follow PIDFILE [-follow-timeout 1m]]
                    [-expected FILE -result FILE [-match-timeout 30s]]
  rq1mapwatch wait -pid PID -expected FILE [-result FILE] [-timeout 30s] [-interval 1ms]

watch runs until -stop-file exists or SIGINT/SIGTERM. The expected file may
appear while it runs. wait exits 0 when the tables match and 3 on timeout.
With -follow, an exit of vinberod does not end watch: it logs the exit, waits
for a different PID in PIDFILE whose maps open, logs the reopen and goes on.
`)
	os.Exit(2)
}

func clock() (wall, mono int64) {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return time.Now().UnixNano(), ts.Nano()
}

func runSnapshot(args []string) error {
	fs := flag.NewFlagSet("snapshot", flag.ExitOnError)
	pid := fs.Int("pid", 0, "vinberod pid")
	out := fs.String("out", "", "write here instead of stdout (must not exist)")
	_ = fs.Parse(args)
	if *pid <= 0 {
		return fmt.Errorf("snapshot needs -pid")
	}
	r, err := openReader(*pid)
	if err != nil {
		return err
	}
	defer r.Close()
	wall, mono := clock()
	entries, err := sweep(r)
	if err != nil {
		return err
	}
	if entries == nil {
		entries = []Entry{}
	}
	doc := map[string]any{"pid": *pid, "unix_ns": wall, "mono_ns": mono, "read_method": r.readMethod(), "entries": entries}
	if *out == "" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	}
	return writeJSONAtomic(*out, doc)
}

type watchConfig struct {
	pid          int
	interval     time.Duration
	log          string
	stopFile     string
	expected     string
	result       string
	matchTimeout time.Duration
	exitOnResult bool
	// follow names a file holding the PID of the vinberod to watch next.
	// With it, the exit of the watched process does not end the run: the
	// watcher waits for a new PID there and goes on with that process's
	// maps, so a daemon restart shows as one gap in the log.
	follow        string
	followTimeout time.Duration
}

// record is one JSONL line of the change log.
type record struct {
	Kind string `json:"kind"`
	*Stamp
	Key   *Key   `json:"key,omitempty"`
	Entry *Entry `json:"entry,omitempty"`
	Error string `json:"error,omitempty"`
}

// source is what one sweep reads: the maps of one vinberod process.
type source interface {
	reader
	readMethod() string
	Close() error
}

// target is the watched vinberod: its maps and its exit.
type target struct {
	pid     int
	reader  source
	exited  func() (bool, error)
	release func()
}

// openTarget watches pid's exit before it opens pid's maps: if the process
// exits while its maps are being found, even when the PID is reused at
// once, the first sweep after that stops.
func openTarget(pid int) (*target, error) {
	exited, release, err := watchProcess(pid)
	if err != nil {
		return nil, err
	}
	r, err := openReader(pid)
	if err != nil {
		release()
		return nil, err
	}
	return &target{pid: pid, reader: r, exited: exited, release: release}, nil
}

func (t *target) close() {
	_ = t.reader.Close()
	t.release()
}

type watcher struct {
	cfg  watchConfig
	open func(pid int) (*target, error)
	cur  *target
	// method is how the tables were last read, kept when no process is
	// being watched.
	method   string
	badSince int64 // mono time the expected file was first unreadable JSON
	tracker  *tracker
	log      *bufio.Writer
	enc      *json.Encoder
	exp      *Expectation
	loaded   int64 // wall
	loadMono int64
	resolved bool
	matched  bool
	sweeps   uint64
	errors   uint64
	overruns uint64
	maxNS    int64
	totalNS  int64
}

func runWatch(ctx context.Context, args []string, waitMode bool) (bool, error) {
	name := "watch"
	if waitMode {
		name = "wait"
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	var c watchConfig
	fs.IntVar(&c.pid, "pid", 0, "vinberod pid")
	fs.DurationVar(&c.interval, "interval", time.Millisecond, "time between sweep starts; a slow sweep delays the next without catch-up")
	fs.StringVar(&c.expected, "expected", "", "expected-set JSON; may appear while running")
	fs.StringVar(&c.result, "result", "", "write the match result here (atomic rename)")
	if waitMode {
		fs.DurationVar(&c.matchTimeout, "timeout", 30*time.Second, "give up this long after the expected set is loaded")
	} else {
		fs.StringVar(&c.log, "log", "", "new JSONL change log")
		fs.StringVar(&c.stopFile, "stop-file", "", "stop once this file exists")
		fs.DurationVar(&c.matchTimeout, "match-timeout", 30*time.Second, "report no match this long after the expected set is loaded")
		fs.StringVar(&c.follow, "follow", "", "after vinberod exits, read the PID of its successor from this file and watch that one")
		fs.DurationVar(&c.followTimeout, "follow-timeout", time.Minute, "with -follow, give up this long after an exit without a successor whose maps open")
	}
	_ = fs.Parse(args)
	c.exitOnResult = waitMode
	if err := c.validate(waitMode); err != nil {
		return false, err
	}
	w := &watcher{cfg: c, open: openTarget, tracker: newTracker()}
	if c.log != "" {
		f, err := os.OpenFile(c.log, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return false, err
		}
		defer f.Close()
		w.log = bufio.NewWriterSize(f, 1<<16)
		w.enc = json.NewEncoder(w.log)
	}
	t, err := w.open(c.pid)
	if err != nil {
		return false, err
	}
	w.cur = t
	defer func() {
		if w.cur != nil {
			w.cur.close()
		}
	}()
	err = w.run(ctx)
	w.writeStop(err)
	return w.matched, errors.Join(err, w.flush())
}

func (w *watcher) writeStop(runErr error) {
	wall, mono := clock()
	stop := map[string]any{"kind": "stop", "unix_ns": wall, "mono_ns": mono, "sweeps": w.sweeps, "errors": w.errors,
		"overruns": w.overruns, "max_sweep_ns": w.maxNS, "read_method": w.readMethod(), "resolved": w.resolved}
	if w.sweeps > 0 {
		stop["mean_sweep_ns"] = w.totalNS / int64(w.sweeps)
	}
	if runErr != nil {
		stop["error"] = runErr.Error()
	}
	w.write(stop)
}

func (c *watchConfig) validate(waitMode bool) error {
	switch {
	case c.pid <= 0:
		return fmt.Errorf("-pid is required")
	case c.interval <= 0 || c.interval > time.Second:
		return fmt.Errorf("-interval must be in (0, 1s]")
	case waitMode && c.expected == "":
		return fmt.Errorf("wait needs -expected")
	case !waitMode && c.log == "":
		return fmt.Errorf("watch needs -log")
	case !waitMode && c.expected != "" && c.result == "":
		return fmt.Errorf("-expected needs -result")
	case c.matchTimeout <= 0:
		return fmt.Errorf("the match timeout must be positive")
	case c.follow != "" && c.followTimeout <= 0:
		return fmt.Errorf("-follow-timeout must be positive")
	}
	for _, p := range []string{c.result, c.result + ".tmp"} {
		if c.result == "" {
			break
		}
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return fmt.Errorf("result path must not exist: %s", p)
		}
	}
	return nil
}

// maxConsecutiveErrors failed sweeps in a row end the run: the tables are
// no longer being observed.
const maxConsecutiveErrors = 100

func (w *watcher) run(ctx context.Context) error {
	wall, mono := clock()
	w.write(map[string]any{"kind": "start", "pid": w.cfg.pid, "interval_ns": w.cfg.interval.Nanoseconds(),
		"unix_ns": wall, "mono_ns": mono, "tables": []string{tableV4, tableV6}})
	next := time.Now()
	var prevStart int64
	consecutive := 0
	for ctx.Err() == nil {
		stamp, err := w.sweepOnce(prevStart)
		prevStart = stamp.StartUnixNS
		if err != nil {
			consecutive++
			if consecutive >= maxConsecutiveErrors {
				return fmt.Errorf("%d consecutive sweeps failed: %w", consecutive, err)
			}
		} else {
			consecutive = 0
		}
		if err := w.flush(); err != nil {
			return err
		}
		if gone, err := w.cur.exited(); err != nil || gone {
			if err != nil || w.cfg.follow == "" {
				return errors.Join(err, fmt.Errorf("vinberod %d exited; its maps are no longer current", w.cur.pid))
			}
			if done, err := w.followSuccessor(ctx); err != nil || done {
				return err
			}
			next = time.Now()
			continue
		}
		done, err := w.control(err == nil)
		if err != nil || done {
			return err
		}
		next = next.Add(w.cfg.interval)
		if now := time.Now(); next.Before(now) {
			next = now
		} else {
			select {
			case <-ctx.Done():
			case <-time.After(time.Until(next)):
			}
		}
	}
	return nil
}

func (w *watcher) sweepOnce(prevStart int64) (Stamp, error) {
	startWall, startMono := clock()
	entries, err := sweep(w.cur.reader)
	endWall, endMono := clock()
	stamp := Stamp{Sweep: w.sweeps, StartUnixNS: startWall, EndUnixNS: endWall, StartMonoNS: startMono, EndMonoNS: endMono, PrevStartUnix: prevStart}
	w.sweeps++
	d := endMono - startMono
	w.totalNS += d
	w.maxNS = max(w.maxNS, d)
	if d > w.cfg.interval.Nanoseconds() {
		w.overruns++
	}
	if err != nil {
		w.errors++
		w.write(record{Kind: "error", Stamp: &stamp, Error: err.Error()})
		return stamp, err
	}
	for _, c := range w.tracker.update(entries, stamp) {
		k := c.Key
		w.write(record{Kind: c.Op, Stamp: &stamp, Key: &k, Entry: c.Entry})
	}
	return stamp, nil
}

// control loads the expectation, resolves it and checks the stop file. It
// returns true when the run should end.
func (w *watcher) control(sweepOK bool) (bool, error) {
	if w.cfg.expected != "" && w.exp == nil {
		if err := w.loadExpected(); err != nil {
			return true, err
		}
	}
	if w.exp != nil && !w.resolved && sweepOK {
		if err := w.resolve(); err != nil {
			return true, err
		}
		if w.resolved && w.cfg.exitOnResult {
			return true, nil
		}
	}
	if w.cfg.stopFile != "" {
		if _, err := os.Stat(w.cfg.stopFile); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return true, err
		}
	}
	return false, nil
}

// partialGrace is how long an expected file may stay unparsable JSON, as a
// file still being written by a producer that does not rename it into place.
const partialGrace = time.Second

func (w *watcher) loadExpected() error {
	exp, err := loadExpectation(w.cfg.expected)
	var syntax *json.SyntaxError
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case errors.As(err, &syntax) || errors.Is(err, io.ErrUnexpectedEOF):
		_, mono := clock()
		if w.badSince == 0 {
			w.badSince = mono
		}
		if mono-w.badSince < partialGrace.Nanoseconds() {
			return nil
		}
		return err
	case err != nil:
		return err
	}
	w.exp = exp
	w.loaded, w.loadMono = clock()
	w.write(map[string]any{"kind": "expected", "unix_ns": w.loaded, "entries": len(*exp.Entries), "match": exp.Match,
		"reference_unix_ns": exp.ReferenceUnixNS})
	return nil
}

// watchProcess reports whether pid has exited. A pidfd survives PID reuse;
// kernels without pidfd_open fall back to signal 0.
func watchProcess(pid int) (func() (bool, error), func(), error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		return func() (bool, error) { return errors.Is(unix.Kill(pid, 0), unix.ESRCH), nil }, func() {}, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("watch vinberod %d: %w", pid, err)
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	exited := func() (bool, error) {
		n, err := unix.Poll(poll, 0)
		if errors.Is(err, unix.EINTR) {
			return false, nil
		}
		return n > 0, err
	}
	return exited, func() { _ = unix.Close(fd) }, nil
}

func (w *watcher) resolve() error {
	ok, at, mismatches, sample := w.tracker.match(w.exp, 10)
	_, mono := clock()
	timedOut := !ok && mono-w.loadMono >= w.cfg.matchTimeout.Nanoseconds()
	if !ok && !timedOut {
		return nil
	}
	w.resolved, w.matched = true, ok
	res := newResult(w.exp, ok, at, mismatches, sample)
	res.TimedOut = timedOut
	res.LoadedUnixNS = w.loaded
	res.ResolvedUnixNS, _ = clock()
	res.Sweeps, res.IntervalNS, res.MaxSweepNS = w.sweeps, w.cfg.interval.Nanoseconds(), w.maxNS
	res.ReadMethod = w.readMethod()
	res.ExpectationSource = w.cfg.expected
	w.write(map[string]any{"kind": "result", "result": res})
	if w.cfg.result == "" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	return writeJSONAtomic(w.cfg.result, res)
}

func (w *watcher) readMethod() string {
	if w.cur != nil {
		w.method = w.cur.reader.readMethod()
	}
	return w.method
}

// followSuccessor runs after the watched vinberod exited: it logs the exit,
// then polls the follow file for a different PID whose maps open, and logs
// the reopen with the gap in observation. The tracker keeps its state, so
// the first sweep of the successor reports every entry that differs from
// the last sweep of the predecessor. It returns true when the stop file
// appeared first.
func (w *watcher) followSuccessor(ctx context.Context) (bool, error) {
	old := w.cur.pid
	w.readMethod()
	w.cur.close()
	w.cur = nil
	exitWall, exitMono := clock()
	w.write(map[string]any{"kind": "exit", "pid": old, "unix_ns": exitWall, "mono_ns": exitMono})
	if err := w.flush(); err != nil {
		return true, err
	}
	poll := max(w.cfg.interval, 10*time.Millisecond)
	attempts := 0
	var lastErr error
	for {
		if pid, err := readPID(w.cfg.follow); err == nil && pid != old {
			attempts++
			t, err := w.open(pid)
			if err == nil {
				w.cur = t
				wall, mono := clock()
				w.write(map[string]any{"kind": "reopen", "pid": pid, "previous_pid": old, "unix_ns": wall, "mono_ns": mono,
					"gap_ns": mono - exitMono, "attempts": attempts})
				return false, w.flush()
			}
			lastErr = err
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			lastErr = err
		}
		if done, err := w.control(false); err != nil || done {
			return true, err
		}
		if _, mono := clock(); mono-exitMono >= w.cfg.followTimeout.Nanoseconds() {
			return true, errors.Join(fmt.Errorf("no successor of vinberod %d within %s", old, w.cfg.followTimeout), lastErr)
		}
		select {
		case <-ctx.Done():
			return true, nil
		case <-time.After(poll):
		}
	}
}

// readPID reads a PID file: one positive decimal number.
func readPID(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("%s: not a PID: %q", path, raw)
	}
	return pid, nil
}

func (w *watcher) write(v any) {
	if w.enc != nil {
		// A failed write surfaces at the next flush.
		_ = w.enc.Encode(v)
	}
}

func (w *watcher) flush() error {
	if w.log == nil {
		return nil
	}
	return w.log.Flush()
}
