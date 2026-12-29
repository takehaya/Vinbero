package apply

import (
	"net/netip"
	"slices"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Guarded by esMu. Keep the same timer until the first rank is installed.
type dfTimers map[[bpf.ESILen]byte]*dfWait

type dfWait struct {
	timer   *time.Timer
	elapsed bool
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
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	entry, err := a.fdbBd.GetEsi(esi)
	if err == nil && (entry == nil || !entry.IsLocalAttached() || entry.DfMode != bpf.DFRFC7432 || entry.DfReady != 0) {
		return
	}
	if a.evpn.dfTimers == nil {
		a.evpn.dfTimers = make(dfTimers)
	}
	if _, started := a.evpn.dfTimers[esi]; started {
		return
	}
	wait := &dfWait{}
	wait.timer = time.AfterFunc(3*time.Second, func() {
		a.evpn.esMu.Lock()
		defer a.evpn.esMu.Unlock()
		if a.evpn.dfTimers[esi] != wait {
			return
		}
		wait.elapsed = true
		a.electDF(esi, a.syncESAttachmentLocked(esi))
		// A successful write removes the timer. Retry even on a quiet ES.
		if a.evpn.dfTimers[esi] == wait {
			wait.timer.Reset(time.Second)
		}
	})
	a.evpn.dfTimers[esi] = wait
}

// RT4Failed also clears a rank reused on replacement. With no timer, an
// incoming RT4 cannot make the segment ready before a successful push.
func (a *Applier) RT4Failed(esi [bpf.ESILen]byte) error {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	a.evpn.dfTimers.cancel(esi)
	entry, err := a.fdbBd.GetEsi(esi)
	if err != nil || entry == nil || entry.DfMode != bpf.DFRFC7432 || entry.DfReady == 0 {
		return err
	}
	next := *entry
	next.DfReady, next.DfCount, next.DfRank = 0, 0, 0
	return a.writeRankLocked(esi, &next)
}

// DFOrigins returns the live candidate list. During graceful restart the
// installed rank still describes the previous run until the hold ends.
func (a *Applier) DFOrigins(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) ([]netip.Addr, bool, string) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	var reason string
	if entry.DfReady == 0 {
		wait := a.evpn.dfTimers[esi]
		switch {
		case wait == nil:
			reason = "RT4 not advertised"
		case wait.elapsed:
			reason = "map write failed"
		default:
			reason = "waiting"
		}
	}
	return a.evpn.esOrigins.candidates(esi, netip.AddrFrom16(entry.LocalPeSrcAddr)), a.evpn.esHeld[esi] != nil, reason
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
	if a.evpn.esHeld[esi] != nil || (entry.DfReady == 0 && (wait == nil || !wait.elapsed)) {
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
