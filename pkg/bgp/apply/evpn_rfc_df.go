package apply

import (
	"net/netip"
	"slices"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Guarded by esMu. A nil timer in the map means the wait elapsed, even
// if the map update then failed and the next RT4 needs to try it again.
type dfTimers map[[bpf.ESILen]byte]*time.Timer

func (d dfTimers) cancel(esi [bpf.ESILen]byte) {
	if t := d[esi]; t != nil {
		t.Stop()
	}
	delete(d, esi)
}

// RT4Sent starts the RFC 7432 section 8.5 wait only after a successful
// local advertisement. The caller serializes advertisements with deletion.
func (a *Applier) RT4Sent(esi [bpf.ESILen]byte) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	entry, err := a.fdbBd.GetEsi(esi)
	if err != nil || entry == nil || !entry.IsLocalAttached() || entry.DfMode != bpf.DFRFC7432 || entry.DfReady != 0 {
		return
	}
	if a.evpn.dfTimers == nil {
		a.evpn.dfTimers = make(dfTimers)
	}
	if _, started := a.evpn.dfTimers[esi]; started {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(3*time.Second, func() {
		a.evpn.esMu.Lock()
		defer a.evpn.esMu.Unlock()
		if a.evpn.dfTimers[esi] != timer {
			return
		}
		a.evpn.dfTimers[esi] = nil
		a.electDF(esi, a.syncESAttachmentLocked(esi))
	})
	a.evpn.dfTimers[esi] = timer
}

// DFOrigins returns the live candidate list. During graceful restart the
// installed rank still describes the previous run until the hold ends.
func (a *Applier) DFOrigins(esi [bpf.ESILen]byte, local [16]byte) ([]netip.Addr, bool) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	return a.evpn.esOrigins.candidates(esi, netip.AddrFrom16(local)), a.evpn.esHeld[esi] != nil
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
	timer, started := a.evpn.dfTimers[esi]
	if a.evpn.esHeld[esi] != nil || (entry.DfReady == 0 && (!started || timer != nil)) {
		return
	}
	next := *entry
	next.DfReady, next.DfCount, next.DfRank = 1, uint8(len(origins)), uint8(slices.Index(origins, local))
	if next == *entry {
		return
	}
	write := a.fdbBd.WriteDFRank
	if a.evpn.esBook != nil {
		write = a.evpn.esBook.WriteDFRank
	}
	if err := write(esi, &next); err != nil {
		a.logger.Error("publish EVPN DF rank", zap.String("esi", bpf.FormatESI(esi)), zap.Error(err))
		return
	}
	delete(a.evpn.dfTimers, esi)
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
