//go:build bench

// rq1mupload offers bounded route updates to a real BGP peer over one
// session: MUP ST1 sessions joined with a fixed ISD, or plain VPNv4 /32
// prefixes whose SRv6 SID moves between two PEs, plus a VPNv4 sentinel moved
// once per second. API call times are source-side bounds, not receiver
// enqueue or application timestamps.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"go.uber.org/zap"
)

type config struct {
	neighbor, nextHop, base, startFile, stopFile, log, expected string
	family, sentinelPrefix                                      string
	sessions, prefixes, rate, burst, behavior                   int
	sentinel, logUpdates                                        bool
	duration, hold, readyTimeout                                time.Duration
	// A fixed route is advertised with the initial routes and never moves;
	// a trigger route is advertised once, triggerAfter into the window.
	// Both are VPNv4 routes to sidA with their own endpoint behavior.
	fixedPrefix, triggerPrefix     string
	fixedBehavior, triggerBehavior int
	triggerAfter                   time.Duration
	// gracefulRestart is the Restart Time offered in the Graceful Restart
	// capability; 0 leaves the capability out. With it negotiated, the
	// speaker sends End-of-RIB after the table on every establishment.
	gracefulRestart int
	// reconnect logs every change of the session state and re-adds the
	// neighbor when an established session goes down, so that it dials
	// again at once rather than after gobgp's idle hold timer.
	reconnect bool
}

const (
	familyMUP   = "mup"
	familyVPNv4 = "vpnv4"

	// The two service SIDs a VPNv4 prefix or the sentinel moves between:
	// PE A terminates the first, PE B the second.
	sidA = "fd00:a::100"
	sidB = "fd00:b::100"

	vpnRD = "65100:100"

	maxRate     = 100_000
	maxBurst    = 1_000_000
	maxPrefixes = 65_536
	// maxSlots bounds one run: 300 seconds at 10,000 updates per second.
	maxSlots = 3_000_000
	// maxRestartTime is the largest Restart Time the capability carries
	// (12 bits, RFC 4724).
	maxRestartTime = 4095
	// sessionPoll is how often the session state is read with -reconnect.
	sessionPoll = 10 * time.Millisecond
)

type event struct {
	Kind       string `json:"kind"`
	RouteType  string `json:"route_type"`
	Initial    bool   `json:"initial,omitempty"`
	Tag        int    `json:"tag"`
	Index      int    `json:"index"`
	Version    int    `json:"version"`
	Prefix     string `json:"prefix"`
	TEID       uint32 `json:"teid,omitempty"`
	SID        string `json:"sid,omitempty"`
	State      string `json:"state,omitempty"` // session events: the new BGP state
	PlannedNS  int64  `json:"planned_ns"`
	DecisionNS int64  `json:"decision_ns"`
	StartNS    int64  `json:"start_ns"`
	EndNS      int64  `json:"end_ns"`
	Error      string `json:"err"`
}

type sessionState struct {
	Prefix  string `json:"prefix"`
	TEID    uint32 `json:"teid"`
	Version int    `json:"successful_updates"`
}

// prefixState is one VPNv4 load prefix. Version counts successful updates;
// the SID is sidA after an even number and sidB after an odd number.
type prefixState struct {
	Prefix  string `json:"prefix"`
	SID     string `json:"sid"`
	Version int    `json:"successful_updates"`
}

// expectedEntry is one entry of the expected set that rq1mapwatch reads.
type expectedEntry struct {
	Table    string   `json:"table"`
	VRF      uint32   `json:"vrf"`
	Prefix   string   `json:"prefix"`
	Segments []string `json:"segments"`
}

// Only the update goroutine changes Sessions; only the sentinel goroutine
// changes Sentinel. A join precedes reading either for the final oracle.
type expectedState struct {
	Complete        bool           `json:"complete"`
	Error           string         `json:"error"`
	Family          string         `json:"family"`
	StartNS         int64          `json:"start_ns"`
	EndNS           int64          `json:"end_ns"`
	Rate            int            `json:"rate"`
	Burst           int            `json:"burst"`
	DurationNS      int64          `json:"duration_ns"`
	Sessions        []sessionState `json:"sessions"`
	Prefixes        []prefixState  `json:"prefixes,omitempty"`
	Sentinel        bool           `json:"sentinel"`
	SentinelPrefix  string         `json:"sentinel_prefix,omitempty"`
	SentinelSID     string         `json:"sentinel_sid"`
	SentinelVersion int            `json:"sentinel_successful_updates"`
	SentinelSkipped int            `json:"sentinel_skipped"`
	FixedPrefix     string         `json:"fixed_prefix,omitempty"`
	// The trigger route's advertise call; zero when there is none or it was
	// never offered.
	TriggerPrefix  string `json:"trigger_prefix,omitempty"`
	TriggerStartNS int64  `json:"trigger_start_ns,omitempty"`
	TriggerEndNS   int64  `json:"trigger_end_ns,omitempty"`
	TriggerError   string `json:"trigger_error,omitempty"`
	// Counters over the scheduled load slots. Skipped slots were not
	// offered because the generator was already late for the next slot.
	Slots          int `json:"slots"`
	UpdatesOK      int `json:"updates_ok"`
	UpdatesFailed  int `json:"updates_failed"`
	UpdatesSkipped int `json:"updates_skipped"`
	// API call bounds of the first and the last successful load update.
	FirstUpdateStartNS int64 `json:"first_update_start_ns"`
	LastUpdateStartNS  int64 `json:"last_update_start_ns"`
	LastUpdateEndNS    int64 `json:"last_update_end_ns"`
	// The rq1mapwatch expected set (VPNv4 only): every load prefix and the
	// sentinel with the SID last accepted by the speaker. The reference is
	// the start of the last successful update of either.
	Match           string           `json:"match,omitempty"`
	ReferenceUnixNS int64            `json:"reference_unix_ns,omitempty"`
	Entries         *[]expectedEntry `json:"entries,omitempty"`
}

type recorder struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (r *recorder) write(e event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.enc.Encode(e) // Direct file writes: no user-space buffer to flush.
}

func prefixes(base string, count int) ([]sessionState, error) {
	addr, err := netip.ParseAddr(base)
	if err != nil || !addr.Is4() || count < 1 {
		return nil, fmt.Errorf("base-address must be IPv4 and count positive")
	}
	result := make([]sessionState, count)
	for i := range result {
		if !addr.IsValid() || !addr.Is4() {
			return nil, fmt.Errorf("IPv4 address range overflows at session %d", i)
		}
		result[i] = sessionState{Prefix: netip.PrefixFrom(addr, 32).String(), TEID: uint32(256 + i)}
		addr = addr.Next()
	}
	return result, nil
}

func vpnPrefixes(base string, count int) ([]prefixState, error) {
	sessions, err := prefixes(base, count)
	if err != nil {
		return nil, err
	}
	result := make([]prefixState, count)
	for i, r := range sessions {
		result[i] = prefixState{Prefix: r.Prefix, SID: sidA}
	}
	return result, nil
}

// vpnSID is the SID after a number of successful updates.
func vpnSID(successfulUpdates int) string {
	if successfulUpdates%2 == 0 {
		return sidA
	}
	return sidB
}

func nextTEID(index, successfulUpdates int) uint32 {
	if successfulUpdates%2 == 0 {
		return uint32(1048576 + index)
	}
	return uint32(2097152 + index)
}

// A late slot is skipped, including equality at the next slot's boundary.
// Advancing the loop index never replays the missed slot as a catch-up burst.
func slot(start time.Time, index, rate int, duration time.Duration, now time.Time) (time.Time, bool) {
	planned := start.Add(time.Duration(index) * time.Second / time.Duration(rate))
	deadline := start.Add(time.Duration(index+1) * time.Second / time.Duration(rate))
	if end := start.Add(duration); deadline.After(end) {
		deadline = end
	}
	return planned, !now.Before(deadline)
}

// spinBelow is the remaining wait under which waitUntil stops sleeping and
// polls the clock. A Go timer can wake more than a millisecond late (the
// runtime sleeps in epoll with millisecond timeouts, then the thread has to
// be woken and scheduled), so waitUntil sets its timer a full spinBelow
// early: with half of it as the margin, a late wake at the start of the load
// missed the first slots of a 3,000/s ladder step.
const spinBelow = 3 * time.Millisecond

// pause waits for d without spinning, for polling that needs no precision.
func pause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func waitUntil(ctx context.Context, at time.Time) error {
	for {
		d := time.Until(at)
		if d <= 0 || ctx.Err() != nil {
			return ctx.Err()
		}
		if d <= spinBelow {
			runtime.Gosched() // let the speaker's goroutines run on this CPU
			continue
		}
		timer := time.NewTimer(d - spinBelow)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

func awaitStart(ctx context.Context, path string, timeout time.Duration) (time.Time, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			ns, e := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
			at := time.Unix(0, ns)
			if e != nil || !at.After(time.Now()) {
				return time.Time{}, fmt.Errorf("start-file must contain future Unix nanoseconds")
			}
			return at, nil
		}
		if !os.IsNotExist(err) {
			return time.Time{}, err
		}
		if err := pause(ctx, 10*time.Millisecond); err != nil {
			return time.Time{}, err
		}
	}
	return time.Time{}, fmt.Errorf("start-file readiness deadline expired")
}

func saveExpected(path string, state *expectedState) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(append(raw, '\n'))
	syncErr, closeErr := f.Sync(), f.Close()
	if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// The MUP BGP key excludes TEID. GoBGP's path comparison also excludes
// MP_REACH_NLRI, so a changing test-only RT makes each TEID replacement visible.
// The controller is still authorized and matched by the unchanged primary RT.
func st1Route(prefix string, teid uint32, version int, nextHop string) bgp.MUPRoute {
	rts := []string{"65000:7"}
	if version > 0 {
		rts = append(rts, fmt.Sprintf("65000:%d", 1000+(version-1)%2))
	}
	return bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:7", RTs: rts, Prefix: prefix,
		TEID: teid, TEIDLen: 32, QFI: 9, Endpoint: "172.16.0.1", NextHop: nextHop}
}

func vpnRoute(prefix, sid, nextHop string, behavior int) bgp.VPNRoute {
	return bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: prefix, RD: vpnRD,
		RTs: []string{vpnRD}, SRv6SID: sid, NextHop: nextHop, EndpointBehavior: uint16(behavior)}
}

func sentinelRoute(sid, nextHop string) bgp.VPNRoute {
	return vpnRoute("10.250.0.1/32", sid, nextHop, 32769)
}

// loadSlots bounds the source workload before creating files or a BGP session.
func loadSlots(c config) (int, error) {
	switch c.family {
	case familyMUP:
		if c.sessions != 64 && c.sessions != 512 {
			return 0, fmt.Errorf("sessions must be 64 or 512")
		}
	case familyVPNv4:
		if c.prefixes < 1 || c.prefixes > maxPrefixes {
			return 0, fmt.Errorf("prefixes must be 1..%d", maxPrefixes)
		}
		if c.behavior < 0 || c.behavior > 65535 {
			return 0, fmt.Errorf("behavior must be 0..65535")
		}
		if c.sentinel {
			if p, err := netip.ParsePrefix(c.sentinelPrefix); err != nil || !p.Addr().Is4() || p != p.Masked() {
				return 0, fmt.Errorf("sentinel-prefix must be a masked IPv4 prefix")
			}
		}
		if err := checkExtraRoutes(c); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("family must be %s or %s", familyMUP, familyVPNv4)
	}
	if c.family != familyVPNv4 && (c.fixedPrefix != "" || c.triggerPrefix != "" || c.fixedBehavior != 0 || c.triggerBehavior != 0 || c.triggerAfter != 0) {
		return 0, fmt.Errorf("the fixed and trigger routes need family %s", familyVPNv4)
	}
	if c.rate < 0 || c.rate > maxRate || c.burst < 0 || c.burst > maxBurst || c.rate != 0 && c.burst != 0 {
		return 0, fmt.Errorf("select rate 1..%d or burst 1..%d, exclusively (both 0: sentinel only)", maxRate, maxBurst)
	}
	if !c.sentinel && c.rate == 0 && c.burst == 0 {
		return 0, fmt.Errorf("a run without the sentinel needs a rate or a burst")
	}
	if c.gracefulRestart < 0 || c.gracefulRestart > maxRestartTime {
		return 0, fmt.Errorf("graceful-restart must be 0..%d seconds", maxRestartTime)
	}
	if c.duration < time.Second || c.duration > 5*time.Minute || c.hold <= 0 || c.readyTimeout <= 0 {
		return 0, fmt.Errorf("duration must be 1s..300s; hold and ready-timeout must be positive")
	}
	slots := c.burst
	if c.rate > 0 {
		slots = int((int64(c.duration)*int64(c.rate) + int64(time.Second) - 1) / int64(time.Second))
	}
	if slots > maxSlots {
		return 0, fmt.Errorf("load exceeds %d scheduled update slots", maxSlots)
	}
	return slots, nil
}

// checkExtraRoutes validates the fixed and trigger routes of a VPNv4 run.
func checkExtraRoutes(c config) error {
	var extra []netip.Prefix
	for _, r := range []struct {
		name, prefix string
		behavior     int
	}{{"fixed", c.fixedPrefix, c.fixedBehavior}, {"trigger", c.triggerPrefix, c.triggerBehavior}} {
		if r.prefix == "" {
			if r.behavior != 0 {
				return fmt.Errorf("%s-behavior needs %s-prefix", r.name, r.name)
			}
			continue
		}
		p, err := netip.ParsePrefix(r.prefix)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return fmt.Errorf("%s-prefix must be a masked IPv4 prefix", r.name)
		}
		if r.behavior < 0 || r.behavior > 65535 {
			return fmt.Errorf("%s-behavior must be 0..65535", r.name)
		}
		extra = append(extra, p)
	}
	if len(extra) == 2 && extra[0].Overlaps(extra[1]) {
		return fmt.Errorf("fixed-prefix and trigger-prefix overlap")
	}
	if c.triggerPrefix == "" {
		if c.triggerAfter != 0 {
			return fmt.Errorf("trigger-after needs trigger-prefix")
		}
	} else if c.triggerAfter <= 0 || c.triggerAfter >= c.duration {
		return fmt.Errorf("trigger-after must fall inside the load window")
	}
	return nil
}

// overlapsExtra reports a fixed or trigger route that overlaps p.
func overlapsExtra(c config, p netip.Prefix) string {
	for _, extra := range []string{c.fixedPrefix, c.triggerPrefix} {
		if extra != "" && netip.MustParsePrefix(extra).Overlaps(p) {
			return extra
		}
	}
	return ""
}

// generator holds the speaker and the state one run changes. Only the load
// loop changes routes, vpn and the update counters; only the sentinel
// goroutine changes the sentinel fields. Both finish before the state is
// saved.
type generator struct {
	c       config
	speaker *gobgp.Session
	record  *recorder
	state   expectedState
	routes  []sessionState
	vpn     []prefixState
}

func (g *generator) call(e event, fn func() error) error {
	e.StartNS = time.Now().UnixNano()
	err := fn()
	e.EndNS = time.Now().UnixNano()
	if err != nil {
		e.Error = err.Error()
	}
	return errors.Join(err, g.record.write(e))
}

func (g *generator) st1(ctx context.Context, prefix string, teid uint32, version int) error {
	return g.speaker.PushMUPT1ST(ctx, st1Route(prefix, teid, version, g.c.nextHop))
}

func (g *generator) sentinelRoute(sid string) bgp.VPNRoute {
	if g.c.family == familyMUP {
		return sentinelRoute(sid, g.c.nextHop)
	}
	return vpnRoute(g.c.sentinelPrefix, sid, g.c.nextHop, g.c.behavior)
}

// advertiseInitial offers the initial routes before the start barrier.
func (g *generator) advertiseInitial(ctx context.Context) error {
	now := func() int64 { return time.Now().UnixNano() }
	if g.c.family == familyMUP {
		for i, r := range g.routes {
			if err := g.call(event{Kind: "initial", Initial: true, RouteType: "st1", Index: i, Prefix: r.Prefix, TEID: r.TEID, DecisionNS: now()}, func() error { return g.st1(ctx, r.Prefix, r.TEID, 0) }); err != nil {
				return err
			}
		}
		if err := g.call(event{Kind: "initial", Initial: true, RouteType: "isd", Index: -1, Prefix: "172.16.0.0/24", SID: "fd00:a:0:100::", DecisionNS: now()}, func() error {
			return g.speaker.PushMUPISD(ctx, bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, RD: "65000:7", RTs: []string{"65000:7"}, Prefix: "172.16.0.0/24",
				SRv6SID: "fd00:a:0:100::", NextHop: g.c.nextHop, SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}})
		}); err != nil {
			return err
		}
	} else {
		for i, r := range g.vpn {
			if err := g.call(event{Kind: "initial", Initial: true, RouteType: "vpn", Index: i, Prefix: r.Prefix, SID: r.SID, DecisionNS: now()}, func() error {
				return g.speaker.Advertise(ctx, vpnRoute(r.Prefix, r.SID, g.c.nextHop, g.c.behavior))
			}); err != nil {
				return err
			}
		}
		if g.c.fixedPrefix != "" {
			if err := g.call(event{Kind: "fixed", Initial: true, RouteType: "vpn", Index: -1, Prefix: g.c.fixedPrefix, SID: sidA, DecisionNS: now()}, func() error {
				return g.speaker.Advertise(ctx, vpnRoute(g.c.fixedPrefix, sidA, g.c.nextHop, g.c.fixedBehavior))
			}); err != nil {
				return err
			}
		}
	}
	if !g.c.sentinel {
		return nil
	}
	route := g.sentinelRoute(sidA)
	if err := g.call(event{Kind: "sentinel", Initial: true, RouteType: "vpn", Index: -1, Prefix: route.Prefix, SID: sidA, DecisionNS: now()}, func() error {
		return g.speaker.Advertise(ctx, route)
	}); err != nil {
		return err
	}
	g.state.SentinelSID = sidA
	return nil
}

// runSentinel moves the sentinel once per second for the active window.
// Its schedule is independent of the load so that a blocked load update
// cannot serialize sentinel emission in the instrument itself; both still
// share one BGP peer.
func (g *generator) runSentinel(ctx context.Context, start time.Time, active time.Duration) error {
	var errs error
	for i := 0; time.Duration(i)*time.Second < active; i++ {
		planned, _ := slot(start, i, 1, active, start)
		if err := waitUntil(ctx, planned); err != nil {
			return errors.Join(errs, err)
		}
		now := time.Now()
		_, late := slot(start, i, 1, active, now)
		sid := vpnSID(g.state.SentinelVersion + 1)
		route := g.sentinelRoute(sid)
		e := event{Kind: "sentinel", RouteType: "vpn", Tag: i + 1, Index: -1, Version: g.state.SentinelVersion + 1, Prefix: route.Prefix, SID: sid, PlannedNS: planned.UnixNano(), DecisionNS: now.UnixNano()}
		if late {
			e.Kind = "skipped"
			g.state.SentinelSkipped++
			errs = errors.Join(errs, g.record.write(e))
			continue
		}
		e.StartNS = time.Now().UnixNano()
		err := g.speaker.Advertise(ctx, route)
		e.EndNS = time.Now().UnixNano()
		if err != nil {
			e.Error = err.Error()
			errs = errors.Join(errs, err)
		} else {
			g.state.SentinelSID, g.state.SentinelVersion = sid, g.state.SentinelVersion+1
			g.state.ReferenceUnixNS = max(g.state.ReferenceUnixNS, e.StartNS)
		}
		errs = errors.Join(errs, g.record.write(e))
	}
	return errs
}

// runTrigger advertises the trigger route once, triggerAfter into the
// window. Only this goroutine changes the trigger fields.
func (g *generator) runTrigger(ctx context.Context, start time.Time) error {
	planned := start.Add(g.c.triggerAfter)
	if err := waitUntil(ctx, planned); err != nil {
		return err
	}
	e := event{Kind: "trigger", RouteType: "vpn", Index: -1, Prefix: g.c.triggerPrefix, SID: sidA, PlannedNS: planned.UnixNano(), DecisionNS: time.Now().UnixNano()}
	e.StartNS = time.Now().UnixNano()
	err := g.speaker.Advertise(ctx, vpnRoute(g.c.triggerPrefix, sidA, g.c.nextHop, g.c.triggerBehavior))
	e.EndNS = time.Now().UnixNano()
	g.state.TriggerStartNS, g.state.TriggerEndNS = e.StartNS, e.EndNS
	if err != nil {
		e.Error = err.Error()
		g.state.TriggerError = e.Error
	}
	return errors.Join(err, g.record.write(e))
}

// loadUpdate builds the update for slot i and the call that offers it.
func (g *generator) loadUpdate(ctx context.Context, i int, planned, now time.Time) (event, func() error, func()) {
	if g.c.family == familyMUP {
		index := i % len(g.routes)
		r := &g.routes[index]
		teid := nextTEID(index, r.Version)
		e := event{Kind: "update", RouteType: "st1", Tag: i + 1, Index: index, Version: r.Version + 1, Prefix: r.Prefix, TEID: teid, PlannedNS: planned.UnixNano(), DecisionNS: now.UnixNano()}
		return e, func() error { return g.st1(ctx, r.Prefix, teid, r.Version+1) }, func() { r.TEID, r.Version = teid, r.Version+1 }
	}
	index := i % len(g.vpn)
	r := &g.vpn[index]
	sid := vpnSID(r.Version + 1)
	e := event{Kind: "update", RouteType: "vpn", Tag: i + 1, Index: index, Version: r.Version + 1, Prefix: r.Prefix, SID: sid, PlannedNS: planned.UnixNano(), DecisionNS: now.UnixNano()}
	return e, func() error { return g.speaker.Advertise(ctx, vpnRoute(r.Prefix, sid, g.c.nextHop, g.c.behavior)) }, func() { r.SID, r.Version = sid, r.Version+1 }
}

// lateSlot reports a rate slot whose window has already passed. A burst has
// no slots to miss.
func (g *generator) lateSlot(start time.Time, i int, active time.Duration, now time.Time) bool {
	if g.c.rate == 0 {
		return false
	}
	_, late := slot(start, i, g.c.rate, active, now)
	return late
}

// runLoad offers the scheduled updates. A late rate slot is skipped and
// counted, never replayed as a catch-up burst; a burst offers every update
// immediately.
func (g *generator) runLoad(ctx context.Context, start time.Time, active time.Duration, slots int) error {
	var loadErr error
	for i := 0; i < slots; i++ {
		planned := start
		if g.c.rate > 0 {
			planned, _ = slot(start, i, g.c.rate, active, start)
		}
		if err := waitUntil(ctx, planned); err != nil {
			return errors.Join(loadErr, err)
		}
		now := time.Now()
		e, offer, commit := g.loadUpdate(ctx, i, planned, now)
		if g.lateSlot(start, i, active, now) {
			g.state.UpdatesSkipped++
			if g.c.logUpdates {
				e.Kind = "skipped"
				loadErr = errors.Join(loadErr, g.record.write(e))
			}
			continue
		}
		e.StartNS = time.Now().UnixNano()
		err := offer()
		e.EndNS = time.Now().UnixNano()
		if err != nil {
			e.Error = err.Error()
			g.state.UpdatesFailed++
			loadErr = errors.Join(loadErr, err)
		} else {
			commit()
			g.state.UpdatesOK++
			if g.state.FirstUpdateStartNS == 0 {
				g.state.FirstUpdateStartNS = e.StartNS
			}
			g.state.LastUpdateStartNS, g.state.LastUpdateEndNS = e.StartNS, e.EndNS
		}
		if g.c.logUpdates || err != nil {
			loadErr = errors.Join(loadErr, g.record.write(e))
		}
	}
	return loadErr
}

// finalize records the final speaker-accepted state and, for VPNv4, the
// expected set in the form rq1mapwatch reads.
func (g *generator) finalize() {
	g.state.Sessions, g.state.Prefixes = g.routes, g.vpn
	if g.c.family != familyVPNv4 {
		return
	}
	g.state.ReferenceUnixNS = max(g.state.ReferenceUnixNS, g.state.LastUpdateStartNS)
	entries := make([]expectedEntry, 0, len(g.vpn)+1)
	for _, r := range g.vpn {
		entries = append(entries, expectedEntry{Table: "headend_v4", Prefix: r.Prefix, Segments: []string{r.SID}})
	}
	if g.c.sentinel {
		entries = append(entries, expectedEntry{Table: "headend_v4", Prefix: g.c.sentinelPrefix, Segments: []string{g.state.SentinelSID}})
	}
	// The fixed route never moves. The trigger route is left out: what its
	// receiver installs for it is what a run with one observes.
	if g.c.fixedPrefix != "" {
		entries = append(entries, expectedEntry{Table: "headend_v4", Prefix: g.c.fixedPrefix, Segments: []string{sidA}})
	}
	g.state.Match, g.state.Entries = "subset", &entries
}

// checkOverlaps refuses a sentinel, fixed or trigger route that overlaps a
// load prefix or one another: each must be its own headend entry.
func checkOverlaps(c config, load []prefixState) error {
	if c.family != familyVPNv4 {
		return nil
	}
	if c.sentinel {
		sentinel := netip.MustParsePrefix(c.sentinelPrefix)
		if extra := overlapsExtra(c, sentinel); extra != "" {
			return fmt.Errorf("sentinel-prefix %s overlaps %s", c.sentinelPrefix, extra)
		}
		for _, r := range load {
			if sentinel.Overlaps(netip.MustParsePrefix(r.Prefix)) {
				return fmt.Errorf("sentinel-prefix %s overlaps load prefix %s", c.sentinelPrefix, r.Prefix)
			}
		}
	}
	for _, r := range load {
		if extra := overlapsExtra(c, netip.MustParsePrefix(r.Prefix)); extra != "" {
			return fmt.Errorf("%s overlaps load prefix %s", extra, r.Prefix)
		}
	}
	return nil
}

func checkPaths(c config) error {
	if c.neighbor == "" || c.nextHop == "" || c.startFile == "" || c.log == "" || c.expected == "" {
		return fmt.Errorf("neighbor, next-hop, start-file, log and expected are required")
	}
	paths := make(map[string]bool)
	for _, path := range []string{c.startFile, c.stopFile, c.log, c.expected, c.expected + ".tmp"} {
		if path == "" {
			continue
		}
		abs, err := filepath.Abs(path)
		if err != nil || paths[abs] {
			return fmt.Errorf("control and output paths must be distinct: %s", path)
		}
		paths[abs] = true
	}
	for _, path := range []string{c.expected, c.expected + ".tmp", c.stopFile} {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			return fmt.Errorf("output/stop path must not exist: %s", path)
		}
	}
	return nil
}

func run(ctx context.Context, c config) (retErr error) {
	slots, err := loadSlots(c)
	if err != nil {
		return err
	}
	if err := checkPaths(c); err != nil {
		return err
	}
	g := &generator{c: c}
	families := []bgp.Family{bgp.FamilyVPNv4}
	if c.family == familyMUP {
		families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyVPNv4}
		g.routes, err = prefixes(c.base, c.sessions)
	} else {
		g.vpn, err = vpnPrefixes(c.base, c.prefixes)
	}
	if err != nil {
		return err
	}
	if err := checkOverlaps(c, g.vpn); err != nil {
		return err
	}
	file, err := os.OpenFile(c.log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	g.record = &recorder{enc: json.NewEncoder(file)}
	g.state = expectedState{Family: c.family, Rate: c.rate, Burst: c.burst, DurationNS: int64(c.duration), Slots: slots, Sentinel: c.sentinel}
	if c.sentinel {
		g.state.SentinelPrefix = g.sentinelRoute(sidA).Prefix
	}
	g.state.FixedPrefix, g.state.TriggerPrefix = c.fixedPrefix, c.triggerPrefix
	saved := false
	defer func() {
		if !saved {
			g.finalize()
			g.state.Error = fmt.Sprint(retErr)
			g.state.EndNS = time.Now().UnixNano()
			retErr = errors.Join(retErr, saveExpected(c.expected, &g.state))
		}
		retErr = errors.Join(retErr, file.Sync())
	}()
	g.speaker = gobgp.NewSession(zap.NewNop())
	if err := g.speaker.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.2", ListenPort: -1}); err != nil {
		return err
	}
	defer func() { _ = g.speaker.Stop(context.Background()) }()
	peer := bgp.PeerConfig{Neighbor: c.neighbor, PeerASN: 65100,
		Families: families, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 2}
	if c.gracefulRestart > 0 {
		peer.GracefulRestart = &bgp.GracefulRestart{RestartTimeSec: uint32(c.gracefulRestart), Families: families}
	}
	if err := g.speaker.AddPeer(ctx, peer); err != nil {
		return err
	}
	if c.reconnect {
		watchCtx, stopWatch := context.WithCancel(ctx)
		watchDone := make(chan error, 1)
		go func() { watchDone <- watchSession(watchCtx, g.speaker, peer, g.record) }()
		defer func() {
			stopWatch()
			retErr = errors.Join(retErr, <-watchDone)
		}()
	}
	if err := g.advertiseInitial(ctx); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "ready: initial advertisements submitted; driver must gate receiver maps")
	start, err := awaitStart(ctx, c.startFile, c.readyTimeout)
	if err != nil {
		return err
	}
	g.state.StartNS = start.UnixNano()
	active := c.duration
	if c.family == familyMUP && c.burst != 0 {
		active = 3 * time.Second // the MUP burst profile keeps its fixed window
	}
	g.state.DurationNS = int64(active)
	sentinelDone := make(chan error, 1)
	go func() {
		if !c.sentinel {
			sentinelDone <- nil
			return
		}
		sentinelDone <- g.runSentinel(ctx, start, active)
	}()
	triggerDone := make(chan error, 1)
	go func() {
		if c.triggerPrefix == "" {
			triggerDone <- nil
			return
		}
		triggerDone <- g.runTrigger(ctx, start)
	}()
	loadErr := g.runLoad(ctx, start, active, slots)
	loadErr = errors.Join(loadErr, <-sentinelDone, <-triggerDone, waitUntil(ctx, start.Add(active)))
	g.finalize()
	g.state.EndNS, g.state.Complete = time.Now().UnixNano(), loadErr == nil
	if loadErr != nil {
		g.state.Error = loadErr.Error()
	}
	if err := saveExpected(c.expected, &g.state); err != nil {
		return errors.Join(loadErr, err)
	}
	saved = true
	fmt.Fprintln(os.Stderr, "load_complete: expected state saved; BGP session held")
	return errors.Join(loadErr, holdSession(ctx, c))
}

// peerControl is the part of the speaker the session watch uses.
type peerControl interface {
	Peers(ctx context.Context) ([]bgp.PeerState, error)
	AddPeer(ctx context.Context, p bgp.PeerConfig) error
	DeletePeer(ctx context.Context, neighbor string) error
}

// watchSession logs every change of the neighbor's session state until ctx
// ends. When an established session goes down -- the receiver restarted --
// it deletes and re-adds the neighbor: gobgp would otherwise wait out its
// idle hold timer (30 s and growing) before dialing again. The routes stay
// in the speaker's table, so the new session carries all of them, and
// End-of-RIB when graceful restart was negotiated.
func watchSession(ctx context.Context, speaker peerControl, peer bgp.PeerConfig, record *recorder) error {
	last := ""
	for {
		peers, err := speaker.Peers(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		state := "absent"
		for _, p := range peers {
			if p.Neighbor == peer.Neighbor {
				state = p.SessionState
			}
		}
		if state != last {
			now := time.Now().UnixNano()
			if err := record.write(event{Kind: "session", Index: -1, State: state, Prefix: peer.Neighbor, StartNS: now, EndNS: now}); err != nil {
				return err
			}
			if last == "established" {
				e := event{Kind: "reconnect", Index: -1, Prefix: peer.Neighbor, StartNS: time.Now().UnixNano()}
				err := errors.Join(speaker.DeletePeer(ctx, peer.Neighbor), speaker.AddPeer(ctx, peer))
				e.EndNS = time.Now().UnixNano()
				if err != nil {
					e.Error = err.Error()
				}
				if err := errors.Join(err, record.write(e)); err != nil {
					if ctx.Err() != nil {
						return nil
					}
					return err
				}
				state = "readded"
			}
			last = state
		}
		if err := pause(ctx, sessionPoll); err != nil {
			return nil
		}
	}
}

// holdSession keeps the session up until the driver creates the stop file.
func holdSession(ctx context.Context, c config) error {
	deadline := time.Now().Add(c.hold)
	for time.Now().Before(deadline) {
		if c.stopFile != "" {
			if _, err := os.Stat(c.stopFile); err == nil {
				return nil
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if err := pause(ctx, 20*time.Millisecond); err != nil {
			return err
		}
	}
	if c.stopFile != "" {
		return fmt.Errorf("stop-file hold deadline expired")
	}
	return nil
}

func main() {
	var c config
	flag.StringVar(&c.neighbor, "neighbor", "", "receiver BGP peer address (AS 65100)")
	flag.StringVar(&c.nextHop, "next-hop", "", "speaker next-hop address")
	flag.StringVar(&c.family, "family", familyMUP, "mup: ST1 sessions and one ISD; vpnv4: /32 prefixes moving between "+sidA+" and "+sidB)
	flag.StringVar(&c.base, "base-address", "10.0.2.2", "first IPv4 session or prefix address; following /32s are consecutive")
	flag.IntVar(&c.sessions, "sessions", 64, "mup: 64 or 512 initial ST1 sessions")
	flag.IntVar(&c.prefixes, "prefixes", 512, fmt.Sprintf("vpnv4: 1..%d load prefixes", maxPrefixes))
	flag.IntVar(&c.behavior, "behavior", 32769, "vpnv4: SRv6 endpoint behavior of the load prefixes and the sentinel; 0 uses the family default")
	flag.BoolVar(&c.sentinel, "sentinel", true, "advertise the sentinel and move it once per second")
	flag.StringVar(&c.sentinelPrefix, "sentinel-prefix", "10.250.0.1/32", "vpnv4: sentinel prefix (mup always uses 10.250.0.1/32)")
	flag.IntVar(&c.rate, "rate", 0, fmt.Sprintf("1..%d updates/s, one prefix after another; excludes burst; 0 with no burst moves only the sentinel", maxRate))
	flag.IntVar(&c.burst, "burst", 0, fmt.Sprintf("1..%d updates offered at once, one prefix after another; excludes rate", maxBurst))
	flag.DurationVar(&c.duration, "duration", 10*time.Second, fmt.Sprintf("load window, 1s..300s (at most %d update slots); a mup burst uses 3s", maxSlots))
	flag.BoolVar(&c.logUpdates, "log-updates", true, "log every load update and skipped slot; false logs only failures, initial routes and the sentinel")
	flag.StringVar(&c.startFile, "start-file", "", "driver atomically publishes future Unix nanoseconds after readiness")
	flag.DurationVar(&c.readyTimeout, "ready-timeout", 2*time.Minute, "maximum wait for start-file")
	flag.StringVar(&c.stopFile, "stop-file", "", "driver creates this file after drain/state checks; must not already exist")
	flag.DurationVar(&c.hold, "hold", 120*time.Second, "maximum session hold after expected state is saved")
	flag.StringVar(&c.log, "log", "", "new JSONL event log")
	flag.StringVar(&c.expected, "expected", "", "new atomic JSON of final speaker-accepted state, not receiver state")
	flag.StringVar(&c.fixedPrefix, "fixed-prefix", "", "vpnv4: one more prefix, advertised to "+sidA+" with the initial routes and never moved")
	flag.IntVar(&c.fixedBehavior, "fixed-behavior", 0, "vpnv4: SRv6 endpoint behavior of the fixed prefix; 0 uses the family default")
	flag.StringVar(&c.triggerPrefix, "trigger-prefix", "", "vpnv4: one more prefix, advertised to "+sidA+" once, trigger-after into the load window")
	flag.IntVar(&c.triggerBehavior, "trigger-behavior", 0, "vpnv4: SRv6 endpoint behavior of the trigger prefix; 0 uses the family default")
	flag.DurationVar(&c.triggerAfter, "trigger-after", 0, "when the trigger prefix is advertised, from the start of the load window; inside the window")
	flag.IntVar(&c.gracefulRestart, "graceful-restart", 0, fmt.Sprintf("offer Graceful Restart with this Restart Time, 1..%d s, so End-of-RIB follows the table on every establishment; 0 offers none", maxRestartTime))
	flag.BoolVar(&c.reconnect, "reconnect", false, "log session state changes and dial again at once when an established session goes down (a receiver restart)")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, c); err != nil {
		fmt.Fprintln(os.Stderr, "rq1mupload:", err)
		os.Exit(1)
	}
}
