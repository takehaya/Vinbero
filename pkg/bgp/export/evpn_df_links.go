package export

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Keep desired RT4 separate from both the installed route and automatic A-D.
// The last reason is only for transition logging, never for deciding membership.
type dfLink struct {
	want       esAdvert
	policy     string
	lastReason string
	early      *list.Element
	resume     bool // lost a sole member's rank, awaiting link recovery
}

type bridgeCount struct{ total, running, unknown uint32 }

func (a *adState) countBridge(c circuit, delta int) {
	if c.bd == 0 {
		return
	}
	n := a.bridge[c.esi]
	n.total = uint32(int(n.total) + delta)
	switch {
	case c.unknown:
		n.unknown = uint32(int(n.unknown) + delta)
	case c.up:
		n.running = uint32(int(n.running) + delta)
	}
	if n.total == 0 {
		delete(a.bridge, c.esi)
		return
	}
	a.bridge[c.esi] = n
}

// DFLinkStatus reports the current evidence and the routes this exporter owns.
type DFLinkStatus struct {
	Tracked, Advertised bool
	Origin              netip.Addr // active route only, excluding pending withdrawals
	Reason, Pending     string
	Running, Total      uint32
}

// Both kinds of segment use the same attachment test. Point-to-point ACs
// never keep a failed bridge up. Automatic A-D waits for its first AC.
func (e *EVPNExporter) linkStatusLocked(id esiID) DFLinkStatus {
	n := e.ad.bridge[id]
	d := e.links[id]
	out := DFLinkStatus{Running: n.running, Total: n.total}
	switch {
	case d == nil:
		out.Reason = "no exporter-owned RT4"
	case d.policy == "off":
		out.Reason = "disabled"
	case e.unreadable:
		out.Reason = "circuits unreadable"
	case n.unknown > 0:
		out.Reason = "circuit liveness unknown"
	case d.policy == "auto" && n.total == 0 && (e.ad.segments[id] == nil || e.ad.byES[id][0] > 0):
		out.Reason = "no bridge circuit known"
	default:
		out.Tracked = true
	}
	return out
}

func (e *EVPNExporter) DFLinkStatus(id esiID) DFLinkStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.linkStatusLocked(id)
	if adv, ok := e.es[id]; ok {
		out.Advertised, out.Origin = true, adv.localPE
	}
	var pending []string
	if err := e.rt4Adds[id]; err != nil {
		pending = append(pending, fmt.Sprintf("add %s: %v", e.links[id].want.rd, err))
	}
	for rd, err := range e.rt4Retry[id] {
		// The speaker retains the path on a failed withdrawal.
		out.Advertised = true
		pending = append(pending, fmt.Sprintf("withdraw %s: %v", rd, err))
	}
	slices.Sort(pending)
	out.Pending = strings.Join(pending, ", ")
	return out
}

// reconcileRT4Locked returns whether the ES wants RT4. On loss, retire
// automatic coverage before RT4, even if one of the A-D withdrawals fails.
func (e *EVPNExporter) reconcileRT4Locked(id esiID, configured bool) (bool, error) {
	d := e.links[id]
	status := e.linkStatusLocked(id)
	if status.Reason != d.lastReason {
		e.logger.Info("DF link tracking changed", zap.String("esi", bpf.FormatESI(id)), zap.Bool("tracked", status.Tracked), zap.String("reason", status.Reason))
		d.lastReason = status.Reason
	}
	df, _ := e.mobility.(adDF)
	want := d.want
	if status.Tracked && status.Running == 0 {
		delete(e.rt4Adds, id)
		var err error
		if s := e.ad.segments[id]; s != nil {
			s.covered = nil
			err = e.withdrawADLocked(s, nil)
		}
		prev, installed := e.es[id]
		if installed {
			e.logger.Info("withdrawing RT4, no running bridge circuit", zap.String("esi", bpf.FormatESI(id)))
			e.disableESLocked(id)
		}
		if df != nil && want.rfc {
			// The applier retries the reset and reports its current state.
			// Keep the automatic A-D retry limited to failed withdrawals.
			sole, reset := df.RT4Lost(id)
			if installed {
				d.resume = sole && prev == want && !configured && !e.ad.deferDF
			}
			if e.ad.segments[id] == nil {
				err = reset
			}
		}
		return false, err
	}
	returning := false
	push := (configured && e.ad.segments[id] == nil) || e.es[id] != want || e.rt4Adds[id] != nil
	if push {
		// A failed withdrawal left the RT4 installed. Replacing it
		// in place does not change the peers' candidate set.
		_, installed := e.es[id]
		returning = !configured && !installed && e.rt4Retry[id][want.rd] == nil
		if err := e.pushRT4Locked(id, want.rd, want.localPE, want.rfc); err != nil {
			return true, e.rt4FailedLocked(id, df, err)
		}
		delete(e.rt4Adds, id)
		if returning {
			e.legacyRT4ChangedLocked(id, want.rd)
		}
	}
	// An operator write cancels the wait even when the same automatic RT4
	// stays installed. Rearm it without sending a redundant update.
	if (push || configured) && df != nil && want.rfc && !e.ad.deferDF {
		// Only a tracked segment has a confirmed running circuit here.
		// Deleting the last circuit can restore RT4 by configuration alone.
		df.RT4SentFrom(id, want.localPE, returning && d.resume && status.Tracked)
	}
	d.resume = false
	return true, nil
}

// Only link tracking withdraws and restores a route we still want.
// Ignore deletion, replacement of an old RD or origin, and RFC segments.
func (e *EVPNExporter) legacyRT4ChangedLocked(id esiID, rd string) {
	d := e.links[id]
	if d == nil || d.want.rfc || d.want.rd != rd {
		return
	}
	if adv, ok := e.es[id]; ok && adv != d.want {
		return
	}
	if df, ok := e.mobility.(adDF); ok {
		df.LegacyRT4Changed(id, d.want.localPE)
	}
}

func (e *EVPNExporter) rt4FailedLocked(id esiID, df adDF, err error) error {
	// A failed legacy refresh can leave the exact desired route installed.
	// There is no missing advertisement to retry in that case.
	if !e.links[id].want.rfc && e.es[id] == e.links[id].want {
		delete(e.rt4Adds, id)
		return err
	}
	if e.rt4Adds[id] == nil && e.ad.segments[id] == nil {
		e.logger.Warn("RT4 advertisement pending, will retry", zap.String("esi", bpf.FormatESI(id)), zap.Error(err))
	}
	if s := e.ad.segments[id]; s != nil {
		if _, ok := e.es[id]; !ok {
			s.covered = nil
		}
	} else if e.links[id].want.rfc {
		// An ordinary RFC replacement used to retire its old route at the RPC.
		e.disableESLocked(id)
	}
	if df != nil && e.links[id].want.rfc {
		_, reset := df.RT4Lost(id)
		err = errors.Join(err, reset)
	}
	e.rt4Adds[id] = err
	return err
}

// Each link failure gets one extra attempt. Only the transition from
// installed to pending withdrawal or from absent to pending add arms it.
// Subsequent failures stay with the one-second and FDB passes.
type earlyRT4Retry struct {
	id       esiID
	withdraw string // empty for an add
	due      time.Time
}

func (e *EVPNExporter) syncLinkLocked(id esiID) {
	prev, installed := e.es[id]
	adding := e.rt4Adds[id] != nil
	e.syncADLocked(id)
	d := e.links[id]
	if d == nil {
		return
	}
	var rd string
	switch {
	case installed && e.rt4Retry[id][prev.rd] != nil:
		rd = prev.rd
	case !adding && e.rt4Adds[id] != nil:
		// The returning link needs an advertisement.
	default:
		if e.rt4Adds[id] == nil && e.rt4Retry[id][d.want.rd] == nil {
			e.cancelEarlyLocked(id)
		}
		return
	}
	e.cancelEarlyLocked(id)
	d.early = e.earlyRT4.PushBack(earlyRT4Retry{id, rd, time.Now().Add(100 * time.Millisecond)})
	if e.earlyRT4.Len() == 1 && e.earlyWake != nil {
		select {
		case e.earlyWake <- struct{}{}:
		default:
		}
	}
}

func (e *EVPNExporter) cancelEarlyLocked(id esiID) {
	if d := e.links[id]; d != nil && d.early != nil {
		e.earlyRT4.Remove(d.early)
		d.early = nil
	}
}

func (e *EVPNExporter) earlyPendingLocked(id esiID, withdraw string) bool {
	d := e.links[id]
	if e.earlyWake == nil || d == nil || d.early == nil {
		return false
	}
	// A replacement add must get its turn before a retained withdrawal
	// of the same RD, even if a regular tick falls inside the 100 ms.
	rd := d.early.Value.(earlyRT4Retry).withdraw
	return rd == withdraw || rd == "" && d.want.rd == withdraw
}

// Never retry a whole table on the short timer. An add reconciles the
// current circuit counts and A-D state. Only the failed RD may be retired.
func (e *EVPNExporter) runEarlyRT4() <-chan time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	for e.earlyRT4.Len() != 0 {
		front := e.earlyRT4.Front()
		r := front.Value.(earlyRT4Retry)
		d := e.links[r.id]
		if d == nil || d.early != front {
			// A stale entry must not block this queue or cancel a successor.
			e.earlyRT4.Remove(front)
			continue
		}
		if delay := time.Until(r.due); delay > 0 {
			return time.After(delay)
		}
		e.earlyRT4.Remove(front)
		d.early = nil
		if r.withdraw == "" {
			if e.rt4Adds[r.id] != nil {
				e.syncADLocked(r.id)
			}
			continue
		}
		s := e.linkStatusLocked(r.id)
		if e.rt4Retry[r.id][r.withdraw] != nil && (r.withdraw != d.want.rd || s.Tracked && s.Running == 0) {
			e.withdrawRT4Locked(r.id, r.withdraw)
		}
	}
	return nil
}

// Only visit pending keys. A successful re-advertisement cancels a pending
// delete for that same RD before we retry any old withdrawals.
func (e *EVPNExporter) retryRT4Locked() {
	for id := range e.rt4Adds {
		if !e.earlyPendingLocked(id, "") {
			e.syncADLocked(id)
		}
	}
	e.retryRT4WithdrawalsLocked()
}

// StartRT4Retry also retries an unavailable circuit snapshot. Stop and join
// before detaching the circuit sink so a late retry cannot reattach it.
func (e *EVPNExporter) StartRT4Retry(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	wake := make(chan struct{}, 1)
	e.mu.Lock()
	e.earlyWake = wake
	e.mu.Unlock()
	go func() {
		defer close(done)
		defer func() {
			// Once the worker exits, the FDB pass owns all pending keys.
			e.mu.Lock()
			e.earlyWake = nil
			e.mu.Unlock()
		}()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		early := e.runEarlyRT4()
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				early = e.runEarlyRT4()
			case <-early:
				early = e.runEarlyRT4()
			case <-tick.C:
				e.inputMu.Lock()
				_ = e.startInputsLocked(false)
				e.inputMu.Unlock()
				e.mu.Lock()
				e.retryRT4Locked()
				e.mu.Unlock()
			}
		}
	}()
	return func() { cancel(); <-done }
}
