package prober

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
)

// chanWire is a wire driven by channels, so the Start/Stop lifecycle can be
// tested without sleeping: the test hands replies to the reader and drives
// shutdown, and the wire reports every probe it is asked to send.
type chanWire struct {
	probes  chan sentProbe
	replies chan chanReply
	closed  chan struct{}
	once    sync.Once
	rel     atomic.Bool
}

type chanReply struct {
	token, seq uint16
	cookie     uint64
	from       netip.Addr
}

func newChanWire() *chanWire {
	return &chanWire{
		probes:  make(chan sentProbe, 1),
		replies: make(chan chanReply),
		closed:  make(chan struct{}),
	}
}

func (w *chanWire) send(t Target, token, seq uint16, cookie uint64) error {
	select {
	case w.probes <- sentProbe{t, token, seq, cookie}:
		return nil
	case <-w.closed:
		return errors.New("wire closed")
	}
}

func (w *chanWire) recv() (uint16, uint16, uint64, netip.Addr, bool) {
	select {
	case r := <-w.replies:
		return r.token, r.seq, r.cookie, r.from, true
	case <-w.closed:
		return 0, 0, 0, netip.Addr{}, false
	}
}

func (w *chanWire) close()   { w.once.Do(func() { close(w.closed) }) }
func (w *chanWire) release() { w.rel.Store(true) }

// New must reject a source that cannot receive a routable reply before it
// opens any socket, so a bad configuration fails without CAP_NET_RAW.
func TestNewRejectsUnroutableSource(t *testing.T) {
	for _, src := range []string{"::1", "fe80::1", "fe80::1%eth0", "::", "::ffff:10.0.0.1", "10.0.0.1"} {
		t.Run(src, func(t *testing.T) {
			p, err := New(newFakeLive(), netip.MustParseAddr(src), Config{}, zap.NewNop())
			if p != nil {
				t.Fatalf("New returned a prober for source %s", src)
			}
			if err == nil || !strings.Contains(err.Error(), "not a routable IPv6 unicast address") {
				t.Fatalf("New(%s) error = %v, want the unroutable-source rejection", src, err)
			}
		})
	}
}

// Start must drive probes on its own; Stop must wake the loop and free the
// descriptors.
func TestProber_StartProbesPeriodically(t *testing.T) {
	w := newChanWire()
	p := newWithWire(newFakeLive(), w, Config{Interval: time.Millisecond, Multiplier: 2}, zap.NewNop())
	p.Register(30, []Target{target(0, "fd00::2")})
	p.Start()

	select {
	case <-w.probes:
	case <-time.After(10 * time.Second):
		t.Fatal("no probe was sent after Start")
	}
	p.Stop()

	if !w.rel.Load() {
		t.Fatal("Stop did not release the wire")
	}
	if st := p.Status(); len(st) != 1 {
		t.Fatalf("status after Stop = %+v, want the registered path", st)
	}
}

// The reader must feed replies into the state machine. The ticker interval
// is long so only the manual tick can touch the path while the reply is in
// flight, keeping the reply's round unambiguous.
func TestProber_ReplyReaderFeedsStateMachine(t *testing.T) {
	w := newChanWire()
	p := newWithWire(newFakeLive(), w, Config{Interval: time.Hour, Multiplier: 2}, zap.NewNop())
	p.Register(31, []Target{target(0, "fd00::2")})
	p.Start()

	p.tick(time.Unix(0, 0))
	var probe sentProbe
	select {
	case probe = <-w.probes:
	case <-time.After(10 * time.Second):
		t.Fatal("tick did not send a probe")
	}
	// The hand-off is synchronous, so the reader has the reply before Stop
	// closes the wire; Stop then waits for the reader to finish handling it.
	w.replies <- chanReply{probe.token, probe.seq, probe.cookie, probe.target.Dst}
	p.Stop()

	if st := p.Status(); len(st) != 1 || st[0].LastReply.IsZero() {
		t.Fatalf("status after Stop = %+v, want the injected reply recorded", st)
	}
}

// Stop may also be used for cleanup when Start was never called.
func TestProber_StopBeforeStart(t *testing.T) {
	w := newChanWire()
	p := newWithWire(newFakeLive(), w, Config{Interval: time.Millisecond}, zap.NewNop())
	p.Stop()
	if !w.rel.Load() {
		t.Fatal("Stop before Start did not release the wire")
	}
}
