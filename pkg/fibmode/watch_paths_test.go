package fibmode

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

func waitReads(t *testing.T, f *fakeNS, n int, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.readCount() >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s: %d reads of the namespace, want at least %d", what, f.readCount(), n)
}

func waitLogCount(t *testing.T, logs *observer.ObservedLogs, msg string, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if logs.FilterMessage(msg).Len() >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%d log lines %q, want at least %d", logs.FilterMessage(msg).Len(), msg, n)
}

// A watcher whose first subscription attempt fails waits and subscribes
// again; once the stream is up it reads the namespace and enters the direct
// mode.
func TestWatcherSubscribesAgainAfterInitialFailure(t *testing.T) {
	f := &fakeNS{snap: eligible(), failSubs: 1}
	m := &fakeMaps{}
	logs, _ := startWatcher(t, f, m)
	waitMode(t, m, true, true, "after the first subscription failed")
	if n := logs.FilterMessage("netlink subscription restored; resyncing").Len(); n != 1 {
		t.Errorf("%d restorations logged, want 1", n)
	}
}

// When the subscription ends and the quit channel fires while the watcher
// waits to subscribe again, the watcher stops instead of retrying forever,
// and writes the full lookup on the way out.
func TestWatcherQuitsWhileResubscribing(t *testing.T) {
	f := &fakeNS{snap: eligible()}
	m := &fakeMaps{}
	logs, stop := startWatcher(t, f, m)
	waitMode(t, m, true, true, "eligible namespace")
	f.mu.Lock()
	f.failSubs = 1 << 30
	ch := f.subs[len(f.subs)-1]
	f.mu.Unlock()
	close(ch)
	waitLogCount(t, logs, "netlink subscription ended; subscribing again; events until then are recovered by a full resync", 1)
	stop()
	if a, b := m.mode(); a || b {
		t.Errorf("after stop: IPv4=%v IPv6=%v, want the full lookup", a, b)
	}
}

// The tables and ifindexes of the snapshot's VRF devices decide which route
// and link events are relevant: a default route in a VRF table and a link
// event of the VRF's interface make the watcher read the namespace again.
func TestWatcherRemembersVRFTablesAndLinks(t *testing.T) {
	vrf := VRF{Name: "red", Index: 10, Table: 100}
	s := &Snapshot{
		Rules:  append(defaultRules(), l3mdevRules()...),
		VRFs:   []VRF{vrf},
		Routes: append(baseRoutes(), vrfRoutes(100)...),
	}
	f := &fakeNS{snap: s}
	m := &fakeMaps{}
	startWatcher(t, f, m)
	waitMode(t, m, true, true, "VRF with closed tables")

	reads := f.readCount()
	f.current() <- routeEvent(unix.AF_INET, 100, unix.RTN_UNICAST)
	waitReads(t, f, reads+1, "a default route in the VRF table")
	waitMode(t, m, true, true, "after a VRF-table change")

	reads = f.readCount()
	f.current() <- []syscall.NetlinkMessage{{
		Header: syscall.NlMsghdr{Type: unix.RTM_NEWLINK},
		Data:   linkMsg(10),
	}}
	waitReads(t, f, reads+1, "a link event of the VRF's interface")
	waitMode(t, m, true, true, "after a VRF link change")
}

// An event stream that fails while the maps are written leaves the watcher
// unable to vouch for the state it just read: both families go back to the
// full lookup.
func TestWatcherStreamFailsWhileMapsAreWritten(t *testing.T) {
	f := &fakeNS{snap: eligible()}
	m := &fakeMaps{}
	m.onSync = func() {
		f.mu.Lock()
		f.down = true
		f.mu.Unlock()
	}
	logs, _ := startWatcher(t, f, m)
	waitLogCount(t, logs, "global VRF FIB lookups: full lookup for both families until the namespace is read again", 1)
	if a, b := m.mode(); a || b {
		t.Errorf("stream failed during the write: IPv4=%v IPv6=%v, want the full lookup", a, b)
	}
}

// A refused local-address write makes the read fail, which the watcher
// retries; until a read succeeds both families stay on the full lookup.
func TestWatcherLocalMapWriteFailureIsRetried(t *testing.T) {
	f := &fakeNS{snap: eligible()}
	m := &fakeMaps{failLocal: true}
	startWatcher(t, f, m)
	waitReads(t, f, 2, "the local-address write failure")
	if a, b := m.mode(); a || b {
		t.Errorf("local map refused: IPv4=%v IPv6=%v, want the full lookup", a, b)
	}
}

// apply writes the mode before the local-address map, so a family that had
// to leave the direct mode is off while its map changes; when that first
// write is refused, apply reports it and the map holds the full lookup.
func TestApplyLeavesTheFullLookupWhenTheFirstWriteIsRefused(t *testing.T) {
	m := &fakeMaps{}
	w := New(m, zap.NewNop())
	if err := w.setMode(true, true); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.failMode = true
	m.mu.Unlock()
	err := w.apply(Decision{V4: Family{Direct: true}, V6: Family{Why: "not direct"}})
	if err == nil {
		t.Fatal("apply succeeded although the map refused the mode write")
	}
	if a, b := m.mode(); a || b {
		t.Errorf("after a refused write: IPv4=%v IPv6=%v, want the full lookup", a, b)
	}
}

// A fallback that cannot write the full lookup is logged; it is not
// silently ignored.
func TestFallBackWriteFailureIsLogged(t *testing.T) {
	m := &fakeMaps{}
	core, logs := observer.New(zap.InfoLevel)
	w := New(m, zap.New(core))
	if err := w.setMode(true, true); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.failAll = true
	m.mu.Unlock()
	w.fallBack("test")
	if n := logs.FilterMessage("global FIB lookup mode: cannot write the full lookup").Len(); n != 1 {
		t.Errorf("%d warnings for the failed fallback, want 1", n)
	}
}

// The full lookup written when the watcher stops can be refused too; the
// watcher logs it and still returns.
func TestRunLogsFailedFinalWrite(t *testing.T) {
	f := &fakeNS{snap: eligible()}
	m := &fakeMaps{}
	logs, stop := startWatcher(t, f, m)
	waitMode(t, m, true, true, "eligible namespace")
	m.mu.Lock()
	m.failAll = true
	m.mu.Unlock()
	stop()
	if n := logs.FilterMessage("global FIB lookup mode: cannot write the full lookup on stop").Len(); n != 1 {
		t.Errorf("%d warnings for the failed final write, want 1", n)
	}
}

// handle reports a relevant event even when the map refuses the write that
// would turn the direct mode off, and logs the refusal.
func TestHandleWarnsWhenTheMapRefusesTheWrite(t *testing.T) {
	m := &fakeMaps{}
	core, logs := observer.New(zap.InfoLevel)
	w := New(m, zap.New(core))
	if err := w.setMode(true, true); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.failAll = true
	m.mu.Unlock()
	if !w.handle(ruleEvent(unix.AF_INET)) {
		t.Fatal("a rule event was reported as irrelevant")
	}
	if n := logs.FilterMessage("global FIB lookup mode: cannot write the full lookup").Len(); n != 1 {
		t.Errorf("%d warnings for the refused write, want 1", n)
	}
}

// Start writes the full lookup before it starts following the namespace; if
// that write fails it reports the error and starts nothing.
func TestStartFailsWhenTheInitialWriteIsRefused(t *testing.T) {
	m := &fakeMaps{failAll: true}
	w := New(m, zap.NewNop())
	err := w.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "global FIB lookup mode") {
		t.Fatalf("Start returned %v, want an error about the global FIB lookup mode", err)
	}
	if len(m.ops) != 0 {
		t.Errorf("writes recorded after a refused initial write: %v", m.ops)
	}
}

// apply remembers each family's local addresses separately: an unchanged
// decision after a successful apply leaves the mode alone.
func TestApplyKeepsTheModeForAnUnchangedDecision(t *testing.T) {
	m := &fakeMaps{}
	w := New(m, zap.NewNop())
	d := Decision{
		V4: Family{Direct: true, Local: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		V6: Family{Direct: true, Local: []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
	}
	if err := w.apply(d); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.ops = nil
	m.mu.Unlock()
	if err := w.apply(d); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	ops := slices.Clone(m.ops)
	m.mu.Unlock()
	for _, op := range ops {
		if strings.HasPrefix(op, "mode ") {
			t.Errorf("a repeated decision changed the mode: writes %v", ops)
			break
		}
	}
}

// A stream that failed while the namespace was read cannot vouch for the
// state the read returned, so the watcher never writes the direct mode from
// that read, even briefly.
func TestWatcherNeverWritesDirectWhenTheStreamFailedDuringRead(t *testing.T) {
	f := &fakeNS{snap: eligible()}
	m := &fakeMaps{}
	_, stop := startWatcher(t, f, m)
	waitMode(t, m, true, true, "eligible namespace")
	f.mu.Lock()
	f.failSubs = 1 << 30
	f.onRead = func() { f.down = true } // called with f.mu held
	m.mu.Lock()
	m.ops = nil
	m.mu.Unlock()
	f.mu.Unlock()
	f.current() <- ruleEvent(unix.AF_INET)
	waitMode(t, m, false, false, "a read on a failed stream")
	stop()
	m.mu.Lock()
	ops := slices.Clone(m.ops)
	m.mu.Unlock()
	if slices.Contains(ops, "mode true true") {
		t.Errorf("the direct mode was written from a read on a failed stream: writes %v", ops)
	}
}
