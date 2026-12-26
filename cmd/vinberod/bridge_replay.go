package main

import (
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// bridgeReplayer runs the bridge FDB of the bridge domains with EVPN
// auto-advertise through the RT2 path again when asked to. It is asked after
// FDB entries an earlier run of the daemon left were removed: a MAC that
// moved behind a local bridge port while the daemon was down was refused
// there for as long as such an entry stood, and the bridge does not report
// it a second time. Requests made while a run is under way are folded into
// one more run after it. A run that reports a failure is repeated after
// each wait of retry, and given up after the last one: nothing else would
// ask again for the MACs it did not reach. A nil *bridgeReplayer does
// nothing.
type bridgeReplayer struct {
	run   func() bool
	retry []time.Duration

	mu      sync.Mutex
	running bool
	again   bool
	stopped bool
	stop    chan struct{}
	wg      sync.WaitGroup
}

// bridgeReplayRetry is how long a failed bridge replay waits before each
// repeat.
var bridgeReplayRetry = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}

// newBridgeReplayer returns a replayer that calls run, one call at a time.
// run reports whether it replayed every bridge.
func newBridgeReplayer(run func() bool) *bridgeReplayer {
	return &bridgeReplayer{run: run, retry: bridgeReplayRetry, stop: make(chan struct{})}
}

// Request asks for a run and returns at once.
func (r *bridgeReplayer) Request() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.stopped:
	case r.running:
		r.again = true
	default:
		r.running = true
		r.wg.Add(1)
		go r.loop()
	}
}

func (r *bridgeReplayer) loop() {
	defer r.wg.Done()
	failures := 0
	for {
		ok := r.run()
		wait, more := r.next(ok, &failures)
		if !more {
			return
		}
		if wait == 0 {
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-r.stop:
			timer.Stop()
			r.mu.Lock()
			r.running = false
			r.mu.Unlock()
			return
		}
	}
}

// next decides what follows a run that reported ok: another run at once for
// a request made meanwhile, another after the returned wait for a failure,
// or the end of the loop (more is false).
func (r *bridgeReplayer) next(ok bool, failures *int) (wait time.Duration, more bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.stopped:
	case r.again:
		r.again = false
		*failures = 0
		return 0, true
	case !ok && *failures < len(r.retry):
		wait = r.retry[*failures]
		*failures++
		return wait, true
	}
	r.running = false
	return 0, false
}

// Stop refuses further requests, ends the wait for a repeat, and waits for
// the run under way. It may be called more than once.
func (r *bridgeReplayer) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.stopped {
		r.stopped = true
		close(r.stop)
	}
	r.mu.Unlock()
	r.wg.Wait()
}

// evpnBridgeReplay returns what runs the bridge FDB of every bridge domain
// with EVPN auto-advertise through the RT2 path again (bindings lists the
// VRF bindings as they are when it runs), in one replay that lists the FDB
// once. It reports whether the replay reached every bridge.
func evpnBridgeReplay(bindings func() []vrfbgp.Binding, coord *server.EvpnCoordinator) func() bool {
	return func() bool {
		var vrfs []string
		for _, b := range bindings() {
			if len(b.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
				vrfs = append(vrfs, b.VRFName)
			}
		}
		return coord.ReplayFDB(vrfs...) == nil
	}
}
