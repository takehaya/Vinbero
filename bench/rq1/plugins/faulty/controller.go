package faulty

import (
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/customcontroller"
)

// Controller steers routes as the custom-behavior example does and injects
// its fault once armed. Calls are serial, as both adapters guarantee.
type Controller struct {
	inner    *customcontroller.Controller
	client   *cplane.Client
	log      func(cplane.LogLevel, string)
	fault    Fault
	behavior uint32

	armed, replaying bool
	// quotaOutcome is the last result logged for a quota declaration, so the
	// log records each change rather than every attempt.
	quotaOutcome string
	// hoard keeps what oom allocated reachable. It belongs to the instance,
	// so a restarted native controller gives it back to the collector.
	hoard [][]byte
	held  uint64
	lines uint64
}

// New decodes the configuration and starts the controller. Both adapters
// call it from configure.
func New(data []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	fault, config, err := DecodeConfig(data, grants)
	if err != nil {
		return nil, err
	}
	inner, err := customcontroller.NewWithConfig(config, client, log)
	if err != nil {
		return nil, err
	}
	c := &Controller{inner: inner, client: client, log: log, fault: fault, behavior: config.Behavior}
	if fault.Kind != None {
		c.armed = !fault.Trigger.IsValid()
		log(cplane.LogInfo, fault.describe())
	}
	return c, nil
}

// Fault is the fault this controller injects.
func (c *Controller) Fault() Fault { return c.fault }

// Update observes the trigger, injects the fault if armed and then steers
// the events.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	for _, ev := range events {
		c.observe(ev)
	}
	c.inject()
	return c.inner.Update(events)
}

// Tick injects an armed fault and retries pending declarations.
func (c *Controller) Tick(now int64) {
	c.inject()
	c.inner.Tick(now)
}

func (c *Controller) observe(ev cplane.Event) {
	switch ev.Kind {
	case cplane.EventStartOfReplay:
		c.replaying = c.replaying || ev.ReplaySource == cplane.BGPSource
	case cplane.EventEndOfReplay:
		c.replaying = c.replaying && ev.ReplaySource != cplane.BGPSource
	case cplane.EventRoute:
		c.observeRoute(ev.Route)
	}
}

func (c *Controller) observeRoute(r cplane.Route) {
	if c.fault.Kind == None || !c.fault.Trigger.IsValid() || !c.isTrigger(r) {
		return
	}
	if r.Withdraw {
		c.armed = false
		return
	}
	// A replayed trigger arms only the crash loop: the other faults fire
	// once per live trigger, so a restarted instance recovers.
	if c.replaying && c.fault.Kind != CrashLoop {
		return
	}
	c.armed = true
}

func (c *Controller) isTrigger(r cplane.Route) bool {
	if r.Family != "vpnv4" || (!r.Withdraw && r.EndpointBehavior != c.behavior) {
		return false
	}
	prefix, err := netip.ParsePrefix(r.Prefix)
	return err == nil && prefix.Masked() == c.fault.Trigger
}

func (c *Controller) inject() {
	if !c.armed {
		return
	}
	switch c.fault.Kind {
	case Spin:
		c.armed = false
		c.log(cplane.LogWarn, "faulty: spinning")
		spin(c.fault.Duration)
	case Trap, CrashLoop:
		c.armed = c.fault.Kind == CrashLoop
		c.log(cplane.LogWarn, "faulty: panicking")
		panic("faulty: injected " + string(c.fault.Kind))
	case OOM:
		c.armed = false
		c.log(cplane.LogWarn, "faulty: allocating")
		c.allocate()
	case Quota:
		c.declareOverQuota()
	case LogFlood:
		c.flood()
	}
}

// spins keeps the loop observable so it cannot be compiled away.
var spins atomic.Uint64

// spin loops for d, or forever when d is zero.
func spin(d time.Duration) {
	if d <= 0 {
		for {
			spins.Add(1)
		}
	}
	for deadline := time.Now().Add(d); time.Now().Before(deadline); {
		spins.Add(1)
	}
}

// allocate keeps allocating until the limit, touching every page so the
// memory is resident and not merely reserved.
func (c *Controller) allocate() {
	for c.fault.LimitBytes == 0 || c.held < c.fault.LimitBytes {
		n := uint64(c.fault.StepBytes)
		if c.fault.LimitBytes != 0 {
			n = min(n, c.fault.LimitBytes-c.held)
		}
		buf := make([]byte, n)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		c.hoard = append(c.hoard, buf)
		c.held += n
	}
	c.log(cplane.LogWarn, fmt.Sprintf("faulty: holding %d bytes", c.held))
}

func (c *Controller) declareOverQuota() {
	outcome := "accepted"
	if err := c.client.ApplyHeadendV4(c.fault.Entries); err != nil {
		outcome = "refused: " + err.Error()
	}
	if outcome == c.quotaOutcome {
		return
	}
	c.quotaOutcome = outcome
	c.log(cplane.LogWarn, fmt.Sprintf("faulty: declaration of %d headend entries %s", len(c.fault.Entries), outcome))
}

// floodPadding makes each flood line a realistic size.
var floodPadding = strings.Repeat("x", 96)

func (c *Controller) flood() {
	for i := 0; i < c.fault.Lines; i++ {
		c.lines++
		c.log(cplane.LogInfo, fmt.Sprintf("faulty: flood %d %s", c.lines, floodPadding))
	}
}
