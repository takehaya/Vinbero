package faulty

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

// recordingHost is a cplane.Host that keeps the entry count of each commit.
type recordingHost struct {
	t       *testing.T
	gen     uint64
	open    map[uint64]int
	commits []int
	deny    bool
}

func (h *recordingHost) Begin(cplane.Kind) uint64 {
	if h.open == nil {
		h.open = map[uint64]int{}
	}
	h.gen++
	h.open[h.gen] = 0
	return h.gen
}

func (h *recordingHost) Put(gen uint64, chunk []byte) cplane.Status {
	var msg v1.PluginApplyChunk
	if err := proto.Unmarshal(chunk, &msg); err != nil {
		h.t.Errorf("undecodable chunk: %v", err)
		return cplane.StatusInvalid
	}
	h.open[gen] += len(msg.GetHeadendEntries())
	return cplane.StatusOK
}

func (h *recordingHost) Commit(gen uint64) cplane.Status {
	n := h.open[gen]
	delete(h.open, gen)
	if h.deny {
		return cplane.StatusDenied
	}
	h.commits = append(h.commits, n)
	return cplane.StatusOK
}

func (h *recordingHost) Abort(gen uint64) { delete(h.open, gen) }

type logLines []string

func (l *logLines) log(_ cplane.LogLevel, msg string) { *l = append(*l, msg) }

func (l logLines) count(substr string) int {
	n := 0
	for _, line := range l {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

var testGrants = cplane.Grants{
	Capabilities:    []string{"headend"},
	Behaviors:       []uint32{DefaultBehavior},
	HeadendPrefixes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
}

func newController(t *testing.T, config string) (*Controller, *recordingHost, *logLines) {
	t.Helper()
	host := &recordingHost{t: t}
	lines := &logLines{}
	c, err := New([]byte(config), testGrants, &cplane.Client{Host: host}, lines.log)
	if err != nil {
		t.Fatalf("New(%s): %v", config, err)
	}
	return c, host, lines
}

func route(prefix string, withdraw bool) cplane.Event {
	return cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{
		Family: "vpnv4", Peer: "192.0.2.1", RD: "65000:1", EndpointBehavior: DefaultBehavior,
		Prefix: prefix, SRv6SID: "fd00:2::100", Withdraw: withdraw,
	}}
}

func replay(events ...cplane.Event) []cplane.Event {
	out := []cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}}
	out = append(out, events...)
	return append(out, cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource})
}

func panics(f func()) (recovered any) {
	defer func() { recovered = recover() }()
	f()
	return nil
}

// Without a fault the plugin is an ordinary receiver: a claimed route in
// its scope becomes a headend entry.
func TestNoFaultSteersRoutes(t *testing.T) {
	c, host, _ := newController(t, `{"schema_version":1}`)
	c.Update(replay(route("10.99.1.0/24", false)))
	if len(host.commits) == 0 || host.commits[len(host.commits)-1] != 1 {
		t.Fatalf("commits = %v, want one entry declared", host.commits)
	}
}

// A trigger replayed to a restarted instance does not fire a one-shot
// fault, so the plugin recovers; a live trigger does.
func TestTrapFiresOnALiveTriggerOnly(t *testing.T) {
	config := `{"schema_version":1,"fault":{"kind":"trap","trigger_prefix":"10.99.200.0/24"}}`
	c, _, _ := newController(t, config)
	if r := panics(func() { c.Update(replay(route("10.99.200.0/24", false))) }); r != nil {
		t.Fatalf("a replayed trigger fired the trap: %v", r)
	}
	if r := panics(func() { c.Update([]cplane.Event{route("10.99.1.0/24", false)}) }); r != nil {
		t.Fatalf("a route that is not the trigger fired the trap: %v", r)
	}
	if r := panics(func() { c.Update([]cplane.Event{route("10.99.200.0/24", false)}) }); r == nil {
		t.Fatal("a live trigger did not fire the trap")
	}
}

// "panic" is the native name for the same fault.
func TestPanicIsTrap(t *testing.T) {
	c, _, _ := newController(t, `{"schema_version":1,"fault":{"kind":"panic"}}`)
	if c.Fault().Kind != Trap {
		t.Fatalf("kind = %s, want trap", c.Fault().Kind)
	}
	if r := panics(func() { c.Tick(0) }); r == nil {
		t.Fatal("a trap without a trigger did not fire on the first call")
	}
}

// A crash loop fires on the replayed trigger too, so every restarted
// instance fails again.
func TestCrashLoopFiresInReplay(t *testing.T) {
	config := `{"schema_version":1,"fault":{"kind":"crashloop","trigger_prefix":"10.99.200.0/24"}}`
	for restart := 0; restart < 3; restart++ {
		c, _, _ := newController(t, config)
		if r := panics(func() { c.Update(replay(route("10.99.200.0/24", false))) }); r == nil {
			t.Fatalf("instance %d survived the replayed trigger", restart)
		}
	}
	c, _, _ := newController(t, `{"schema_version":1,"fault":{"kind":"crashloop"}}`)
	for call := 0; call < 3; call++ {
		if r := panics(func() { c.Tick(0) }); r == nil {
			t.Fatalf("call %d of an untriggered crash loop survived", call)
		}
	}
}

func TestBoundedSpinReturns(t *testing.T) {
	c, _, _ := newController(t, `{"schema_version":1,"fault":{"kind":"busy","duration_ms":50}}`)
	start := time.Now()
	c.Tick(0)
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("spin returned after %s, want at least 50ms", elapsed)
	}
	// It fired once; the next call does not spin again.
	start = time.Now()
	c.Tick(0)
	if elapsed := time.Since(start); elapsed >= 50*time.Millisecond {
		t.Fatalf("a spin without a new trigger took %s", elapsed)
	}
}

func TestBoundedAllocationHoldsItsLimit(t *testing.T) {
	c, _, lines := newController(t, `{"schema_version":1,"fault":{"kind":"allocbomb","step_bytes":65536,"limit_bytes":1000000}}`)
	c.Tick(0)
	if c.held != 1000000 {
		t.Fatalf("held %d bytes, want exactly the limit", c.held)
	}
	if lines.count("holding 1000000 bytes") != 1 {
		t.Fatalf("log = %v, want the held figure", *lines)
	}
}

// Quota abuse declares one entry more than the default quota on every call,
// and logs each change of outcome rather than every attempt.
func TestQuotaDeclaresPastTheDefaultQuota(t *testing.T) {
	c, host, lines := newController(t, `{"schema_version":1,"fault":{"kind":"quota"}}`)
	host.deny = true
	c.Tick(0)
	c.Tick(0)
	host.deny = false
	c.Tick(0)
	// The receiver half may also commit its own, empty, set.
	abusive := 0
	for _, n := range host.commits {
		if n == DefaultEntries {
			abusive++
		}
	}
	if abusive != 1 {
		t.Fatalf("accepted commits = %v, want one of %d entries", host.commits, DefaultEntries)
	}
	if got := lines.count("refused"); got != 1 {
		t.Fatalf("refusals logged %d times, want once: %v", got, *lines)
	}
	if got := lines.count("accepted"); got != 1 {
		t.Fatalf("acceptance logged %d times, want once", got)
	}
	for _, e := range c.Fault().Entries {
		if p := netip.MustParsePrefix(e.TriggerPrefix); !testGrants.HeadendPrefixes[0].Contains(p.Addr()) || p.Bits() != 32 {
			t.Fatalf("entry %s is outside the headend scope", e.TriggerPrefix)
		}
	}
}

// Withdrawing the trigger stops a persistent fault.
func TestLogFloodStopsWhenTheTriggerIsWithdrawn(t *testing.T) {
	config := `{"schema_version":1,"fault":{"kind":"logflood","trigger_prefix":"10.99.200.0/24","lines":10}}`
	c, _, lines := newController(t, config)
	c.Update([]cplane.Event{route("10.99.200.0/24", false)})
	c.Tick(0)
	if got := lines.count("faulty: flood"); got != 20 {
		t.Fatalf("flood lines = %d, want 10 per call over 2 calls", got)
	}
	c.Update([]cplane.Event{route("10.99.200.0/24", true)})
	c.Tick(0)
	if got := lines.count("faulty: flood"); got != 20 {
		t.Fatalf("flood continued after the trigger was withdrawn: %d lines", got)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, tc := range []struct{ config, want string }{
		{`{"schema_version":1,"fault":{"kind":"melt"}}`, "is not one of"},
		{`{"schema_version":1,"fault":{"kind":"trap","duration_ms":10}}`, "fault.duration_ms does not apply"},
		{`{"schema_version":1,"fault":{"kind":"spin","lines":10}}`, "fault.lines does not apply"},
		{`{"schema_version":1,"fault":{"kind":"trap","trigger_prefix":"fd00::/64"}}`, "invalid IPv4 prefix"},
		{`{"schema_version":1,"fault":{"kind":"quota","entries":70000}}`, "does not fit in 10.99.0.0/16"},
		{`{"schema_version":1,"fault":{"kind":"quota","segment":"10.0.0.1"}}`, "invalid IPv6 SID"},
		{`{"schema_version":1,"fault":{"kind":"spin","duration_ms":90000000}}`, "must not exceed"},
		{`{"schema_version":1,"fault":{"kind":"trap","extra":1}}`, "extra"},
		{`{"schema_version":1,"fault":{"kind":"logflood","lines":4294967295}}`, "fault.lines must not exceed"},
		{`{"schema_version":1,"fault":{"kind":"oom","step_bytes":4294967295}}`, "fault.step_bytes must not exceed"},
		{`{"schema_version":1,"fault":{"kind":"quota","entries":4294967295}}`, "fault.entries must not exceed"},
	} {
		_, err := New([]byte(tc.config), testGrants, &cplane.Client{Host: &recordingHost{t: t}}, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("New(%s) = %v, want an error containing %q", tc.config, err, tc.want)
		}
	}
}

// A registration that claims nothing still gets the plugin's own codepoint,
// not the custom-behavior example's.
func TestBehaviorDefaultsToTheFaultyCodepoint(t *testing.T) {
	_, config, err := DecodeConfig(nil, cplane.Grants{})
	if err != nil {
		t.Fatal(err)
	}
	if config.Behavior != DefaultBehavior {
		t.Fatalf("behavior = 0x%04X, want 0x%04X", config.Behavior, DefaultBehavior)
	}
}

// Quota needs somewhere in scope to declare its entries.
func TestQuotaNeedsAHeadendPrefix(t *testing.T) {
	grants := cplane.Grants{Capabilities: []string{"headend"}}
	if _, _, err := DecodeConfig([]byte(`{"schema_version":1,"fault":{"kind":"quota"}}`), grants); err == nil {
		t.Fatal("quota without a headend prefix was accepted")
	}
}
