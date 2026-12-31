package apply

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Guarded by esMu. Keep the same timer until the first rank is installed.
type dfTimers map[[bpf.ESILen]byte]*dfWait

type dfWait struct {
	timer   *time.Timer
	origin  netip.Addr
	elapsed bool
	reset   bool // retry clearing a previously installed rank
	resume  bool // RT4 went out while that reset was pending
}

func (d dfTimers) cancel(esi [bpf.ESILen]byte) {
	if t := d[esi]; t != nil {
		t.timer.Stop()
	}
	delete(d, esi)
}

// RT4Sent starts the RFC 7432 section 8.5 wait only after a successful
// local advertisement. The caller serializes advertisements with deletion.
func (a *Applier) RT4Sent(esi [bpf.ESILen]byte) {
	a.RT4SentFrom(esi, netip.Addr{})
}

// RT4SentFrom ties an exporter callback to the address the speaker accepted.
// A link event may finish after an operator write replaced that address.
func (a *Applier) RT4SentFrom(esi [bpf.ESILen]byte, origin netip.Addr) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	if w := a.evpn.esWriting; w != nil && w.esi == esi {
		w.rt4Sent, w.rt4Origin = true, origin
		return
	}
	a.rt4SentLocked(esi, origin)
}

func (a *Applier) rt4SentLocked(esi [bpf.ESILen]byte, origin netip.Addr) {
	if w := a.evpn.dfTimers[esi]; w != nil {
		if w.reset {
			w.resume, w.origin = true, origin
			a.retryResetLocked(esi, w)
			return
		}
		if w.origin == origin {
			return
		}
		a.evpn.dfTimers.cancel(esi)
	}
	a.startDFWaitLocked(esi, origin)
}

func (a *Applier) startDFWaitLocked(esi [bpf.ESILen]byte, origin netip.Addr) {
	entry, err := a.fdbBd.GetEsi(esi)
	// An in-flight push can finish after the operator removed the entry.
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return
	}
	if err == nil && (entry == nil || !entry.IsLocalAttached() || entry.DfMode != bpf.DFRFC7432 || entry.DfReady != 0) {
		return
	}
	if err == nil && origin.IsValid() && origin != netip.AddrFrom16(entry.LocalPeSrcAddr) {
		return
	}
	a.scheduleDFLocked(esi, &dfWait{origin: origin}, 3*time.Second)
}

func (a *Applier) scheduleDFLocked(esi [bpf.ESILen]byte, wait *dfWait, delay time.Duration) {
	if a.evpn.dfTimers == nil {
		a.evpn.dfTimers = make(dfTimers)
	}
	wait.timer = time.AfterFunc(delay, func() {
		a.evpn.esMu.Lock()
		defer a.evpn.esMu.Unlock()
		if a.evpn.dfTimers[esi] != wait {
			return
		}
		if wait.reset {
			a.retryResetLocked(esi, wait)
		} else {
			wait.elapsed = true
			// The hold release runs the election. Keep the elapsed
			// wait so it can publish immediately without polling.
			if a.evpn.esHeld[esi] != nil {
				return
			}
			a.electDF(esi, a.syncESAttachmentLocked(esi))
		}
		// A successful write removes the timer. Retry even on a quiet ES.
		if a.evpn.dfTimers[esi] == wait {
			wait.timer.Reset(time.Second)
		}
	})
	a.evpn.dfTimers[esi] = wait
}

func (a *Applier) retryResetLocked(esi [bpf.ESILen]byte, wait *dfWait) {
	if w := a.evpn.esWriting; w != nil && w.esi == esi {
		return
	}
	if a.clearRankLocked(esi) != nil {
		return
	}
	a.evpn.dfTimers.cancel(esi)
	if wait.resume {
		a.startDFWaitLocked(esi, wait.origin)
	}
}

// RT4Failed also clears a rank reused on replacement. With no timer, an
// incoming RT4 cannot make the segment ready before a successful push.
func (a *Applier) RT4Failed(esi [bpf.ESILen]byte) error {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	if w := a.evpn.esWriting; w != nil && w.esi == esi {
		w.rt4Lost, w.rt4Sent = true, false
		return nil
	}
	return a.rt4FailedLocked(esi)
}

func (a *Applier) rt4FailedLocked(esi [bpf.ESILen]byte) error {
	if w := a.evpn.dfTimers[esi]; w != nil && w.reset {
		w.resume = false
		return nil
	}
	a.evpn.dfTimers.cancel(esi)
	err := a.clearRankLocked(esi)
	if err != nil {
		a.logger.Warn("clear EVPN DF rank, will retry", zap.String("esi", bpf.FormatESI(esi)), zap.Error(err))
		a.scheduleDFLocked(esi, &dfWait{reset: true}, time.Second)
	}
	return err
}

func (a *Applier) clearRankLocked(esi [bpf.ESILen]byte) error {
	entry, err := a.fdbBd.GetEsi(esi)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil || entry == nil || entry.DfMode != bpf.DFRFC7432 || entry.DfReady == 0 {
		return err
	}
	next := *entry
	next.DfReady, next.DfCount, next.DfRank = 0, 0, 0
	return a.writeRankLocked(esi, &next)
}

// DFOrigins returns the live candidate list. During graceful restart the
// installed rank is held only while it is still ready.
func (a *Applier) DFOrigins(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) ([]netip.Addr, bool, string) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	held := a.evpn.esHeld[esi] != nil
	var reason string
	if wait := a.evpn.dfTimers[esi]; wait != nil && wait.reset {
		reason = "map reset failed"
	} else if entry.DfReady == 0 {
		switch {
		case wait == nil:
			reason = "RT4 not advertised"
		case wait.elapsed && held:
			reason = "waiting for graceful restart"
		case wait.elapsed:
			reason = "map write failed"
		default:
			reason = "waiting"
		}
	}
	return a.evpn.esOrigins.candidates(esi, netip.AddrFrom16(entry.LocalPeSrcAddr)), held && entry.DfReady != 0 && reason == "", reason
}

func (a *Applier) electRFCLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, local netip.Addr) {
	if w := a.evpn.esWriting; w != nil && w.esi == esi {
		return
	}
	origins := a.evpn.esOrigins.candidates(esi, local)
	if s := a.evpn.esOrigins.segments[esi]; s != nil {
		// netip.Compare orders IPv4 first, like zebra-rs using Rust IpAddr.
		mixed := origins[0].Is4()
		if mixed && !s.mixed {
			a.logger.Warn("mixed RT4 origins, ordering IPv4 before IPv6", zap.String("esi", bpf.FormatESI(esi)))
		}
		if s.mismatch > 0 && !s.warned {
			a.logger.Warn("peer requests another DF algorithm or capabilities, using algorithm 0 without capabilities", zap.String("esi", bpf.FormatESI(esi)))
		}
		s.mixed, s.warned = mixed, s.mismatch > 0
	}
	wait := a.evpn.dfTimers[esi]
	// The first map read may have failed when the wait started.
	if wait != nil && !wait.reset && wait.origin.IsValid() && wait.origin != local {
		a.evpn.dfTimers.cancel(esi)
		return
	}
	if a.evpn.esHeld[esi] != nil || (wait != nil && wait.reset) || (entry.DfReady == 0 && (wait == nil || !wait.elapsed)) {
		return
	}
	next := *entry
	next.DfReady, next.DfCount, next.DfRank = 1, uint8(len(origins)), uint8(slices.Index(origins, local))
	if next != *entry {
		if err := a.writeRankLocked(esi, &next); err != nil {
			a.logger.Error("publish EVPN DF rank", zap.String("esi", bpf.FormatESI(esi)), zap.Error(err))
			return
		}
	}
	a.evpn.dfTimers.cancel(esi)
}

func (a *Applier) writeRankLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) error {
	if a.evpn.esBook != nil {
		return a.evpn.esBook.WriteDFRank(esi, entry)
	}
	return a.fdbBd.WriteDFRank(esi, entry)
}

// A peer without the community may use either rule. One warning on
// transition is enough, including when a reflected path is replayed.
func (a *Applier) warnDFModeLocked(esi [bpf.ESILen]byte, rfc bool) {
	s := a.evpn.esOrigins.segments[esi]
	if s == nil {
		return
	}
	uncertain := (rfc && s.advertised < len(s.paths)) || (!rfc && s.advertised > 0)
	if uncertain && !s.unverified {
		a.logger.Warn("RT4 DF Election community differs from local advertisement, verify DF mode and service IDs across PEs", zap.String("esi", bpf.FormatESI(esi)))
	}
	s.unverified = uncertain
}
