package export

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
)

type macRepairer interface {
	MACPublication(bgp.EVPNMACKey, esiID) (uuid.UUID, bool)
	RestoreMAC(bgp.EVPNRoute, esiID, uuid.UUID) (uint32, bool, error)
}

type segmentReader interface {
	fdbEntryReader
	GetFdbOwner(uint16, net.HardwareAddr) (bpf.OwnerTag, bool, error)
	GetEsi(esiID) (*bpf.EsiEntry, error)
}

// repairPause is the time between two runs of the repair worker.
const repairPause = 5 * time.Second

// StartMACRepair starts after replay. A peer can suppress an unchanged
// local RT2 without a new local learn when that peer eventually leaves.
// Stop and join before detaching the exporter or stopping the session.
func (e *EVPNExporter) StartMACRepair(ctx context.Context) func() {
	return e.startMACRepair(ctx, repairPause)
}

func (e *EVPNExporter) startMACRepair(ctx context.Context, pause time.Duration) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var scratch repairBuffer
		timer := time.NewTimer(pause)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				e.repairPass(ctx, &scratch)
				timer.Reset(pause)
			}
		}
	}()
	return func() { cancel(); <-done }
}

type repairKey struct {
	key    bgp.EVPNMACKey
	origin rt2Origin
}

// Only the worker owns this scratch space. Clear string references after
// every domain and release oversized buffers once the table shrinks.
type repairBuffer struct {
	ids  []uint16
	keys []repairKey
}

// Snapshot a single BD at a time. Include segments still advertising zero
// so a rolling upgrade or rollback cannot strand their surviving hosts.
func (e *EVPNExporter) repairPass(ctx context.Context, buf *repairBuffer) {
	e.settleHosts()
	r, ok := e.evpn.(macRepairer)
	if !ok {
		return
	}
	e.mu.Lock()
	buf.ids = slices.AppendSeq(buf.ids[:0], maps.Keys(e.ad.byBD))
	e.mu.Unlock()
	maxKeys := 0
	for _, bd := range buf.ids {
		if bd == 0 {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		st, keys := e.snapshotRepairKeys(bd, buf.keys)
		maxKeys = max(maxKeys, len(keys))
		for _, k := range keys {
			if ctx.Err() != nil {
				return
			}
			id, live := r.MACPublication(k.key, k.origin.esi)
			if !live && id != uuid.Nil && ctx.Err() == nil {
				e.repairMissing(bd, st, k, id, r)
			}
		}
		clear(keys)
		buf.keys = keys[:0]
	}
	if cap(buf.keys) > maxKeys*4 {
		buf.keys = nil
	}
}

// maxRetries bounds the hosts left to another PE that one run of the repair
// worker tries again, over all domains. The map gives them in no fixed order.
const maxRetries = 1024

// settleHosts does for silent hosts what cannot wait for the FDB pass, which
// runs only every few minutes. It covers domains without a known circuit too: a
// failed read at startup leaves the circuit list empty. The caller must not
// hold e.mu.
func (e *EVPNExporter) settleHosts() {
	e.mu.Lock()
	defer e.mu.Unlock()
	tries := 0
	for bd, st := range e.bds {
		if st.draining {
			continue
		}
		before := st.rt2Count()
		e.settleTiesLocked(bd, st)
		e.yieldSegmentHostsLocked(bd, st)
		for mac, elsewhere := range st.unsettled {
			if !elsewhere {
				continue
			}
			if tries++; tries > maxRetries {
				break
			}
			if d := e.decideLocked(bd, st, mac); d.changed {
				e.putAllLocked(bd, st, mac, d)
			}
		}
		if st.rt2Count() < before {
			e.refillAllRT2Locked(bd, st)
		}
	}
}

// settleTiesLocked times the remote rows that count as absent (tiedLocked), and
// withdraws a host whose row stays one. A new row gets a fresh wait only
// if the worker, an event or an FDB pass saw the gap. It reads the rows of the
// advertised hosts whose own row is known to be gone. One that went unseen is
// known from the next event or pass.
func (e *EVPNExporter) settleTiesLocked(bd uint16, st *bdState) {
	for mac, last := range st.onSegment {
		if !last.rowGone || last.esi == (esiID{}) {
			continue
		}
		var id esiID
		remote := false
		if st.hostAdvertised(mac) {
			id, remote = e.remoteRowLocked(bd, mac)
		}
		switch {
		case !remote || id != (esiID{}):
			last.tied = time.Time{}
			st.onSegment[mac] = last
		case !last.tied.IsZero():
			e.putAllLocked(bd, st, mac, e.decideLocked(bd, st, mac))
		case e.tiedLocked(st, mac):
			last.tied = time.Now()
			st.onSegment[mac] = last
		}
	}
}

// remoteRowLocked returns the ESI of mac's FDB row if that is a remote one.
func (e *EVPNExporter) remoteRowLocked(bd uint16, mac string) (id esiID, ok bool) {
	r, ok := e.sidOps.(fdbEntryReader)
	hw, err := net.ParseMAC(mac)
	if !ok || err != nil {
		return id, false
	}
	f, err := r.GetFdb(bd, hw)
	if err != nil || f == nil || f.IsRemote == 0 {
		return id, false
	}
	return f.Esi, true
}

// yieldSegmentHostsLocked withdraws a host of an unknown circuit once fdb_map
// has it behind another member of a segment of this PE. After a restart the
// neighbours are read before the sessions are up, so that member's routes come
// too late to hold the host back. For any other host the FDB pass is soon
// enough.
func (e *EVPNExporter) yieldSegmentHostsLocked(bd uint16, st *bdState) {
	for _, mac := range slices.Sorted(maps.Keys(st.unsettled)) {
		if !st.hostAdvertised(mac) {
			continue
		}
		if id, remote := e.remoteRowLocked(bd, mac); !remote || e.ad.segments[id] == nil {
			continue
		}
		for _, key := range slices.SortedFunc(maps.Keys(st.hostsByMAC[mac]), compareMACKeys) {
			if _, sent := st.advertisedHosts[key]; sent {
				e.recheckLocked(bd, st, key)
			}
		}
	}
}

func (e *EVPNExporter) snapshotRepairKeys(bd uint16, buf []repairKey) (*bdState, []repairKey) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.bds[bd]
	if st == nil || st.draining {
		return nil, buf[:0]
	}
	rd := vpnid.Canonical(st.binding.RD)
	keys := slices.Grow(buf[:0], len(st.advertised)+len(st.advertisedHosts))
	for _, sent := range []map[bgp.EVPNMACKey]rt2Origin{st.advertised, st.advertisedHosts} {
		for k, o := range sent {
			k.RD = rd
			keys = append(keys, repairKey{k, o})
		}
	}
	return st, keys
}

// repairOriginLocked returns the origin decideRT2 gives a host with a local
// FDB row on a running circuit of an all-active segment, and that segment,
// which can be without the option. Read only. In particular, do not repair a
// remote FDB entry here or refresh its age. A remembered neighbour alone is
// insufficient.
func (e *EVPNExporter) repairOriginLocked(bd uint16, st *bdState, key bgp.EVPNMACKey) (o rt2Origin, physical esiID, ok bool) {
	r, ok := e.sidOps.(segmentReader)
	mac, err := net.ParseMAC(key.MAC)
	if !ok || err != nil {
		return o, physical, false
	}
	f, at, _ := e.rt2FactsLocked(bd, st, key.MAC)
	d := decideRT2(f)
	c, _, _ := e.circuitLocked(bd, at)
	if !f.row.local() || !c.up || c.esi == (esiID{}) {
		return o, physical, false
	}
	// A pin stands on a segment with the option. An entry of another owner
	// is not this PE's own learn.
	if f.row == rowStatic {
		ok = d.segment
	} else {
		_, owned, err := r.GetFdbOwner(bd, mac)
		ok = err == nil && !owned
	}
	if !ok {
		return o, physical, false
	}
	es, err := r.GetEsi(c.esi)
	ok = err == nil && es != nil && es.IsLocalAttached() && es.RedundancyMode == uint8(v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE)
	return e.originOfLocked(bd, key, d), c.esi, ok
}

// Repairs and segment MAC+IP updates already have an origin. Only
// record their result if the claim still has the requested number.
func (e *EVPNExporter) prepareRestoreLocked(bd uint16, key bgp.EVPNMACKey, origin rt2Origin) macAttempt {
	seq, attempt := e.prepareMACSeqLocked(bd, key, false)
	if seq != origin.seq {
		attempt.record = nil
	}
	return attempt
}

func (e *EVPNExporter) repairMissing(bd uint16, st *bdState, candidate repairKey, missing uuid.UUID, r macRepairer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := candidate.key
	if e.bds[bd] != st || st.draining || e.ad.bootMAC[key] {
		return
	}
	if owner, current := e.macPublicationLocked(key); owner != bd || current != st {
		return
	}
	if limit := st.binding.MaxPrefixes; limit != 0 && uint32(len(st.advertised)+len(st.advertisedHosts)) > limit {
		return
	}
	key.RD = st.binding.RD
	local, sent, wait := st.local, st.advertised, st.waiting
	if key.IPAddr != "" {
		local, sent, wait = st.localHosts, st.advertisedHosts, st.waitingHosts
	}
	if _, ok := local[key]; !ok {
		return
	}
	if _, waiting := wait.index[key]; waiting {
		return
	}
	if o, ok := sent[key]; !ok || o != candidate.origin {
		return
	}
	origin, physical, ok := e.repairOriginLocked(bd, st, key)
	if !ok || origin.esi != candidate.origin.esi {
		return
	}
	route, ok := e.repairRouteLocked(bd, st, key, origin)
	if !ok {
		return
	}
	attempt := e.prepareRestoreLocked(bd, key, origin)
	if attempt.blocked {
		return
	}
	seq, added, err := r.RestoreMAC(route, physical, missing)
	if err != nil {
		e.logPushErrorLocked(st, key, "restore local RT2", err, zap.String("mac", key.MAC))
	} else if added {
		sent[key] = origin.restoredOriginLocked(attempt.record, seq)
		delete(st.refused, key)
	}
}

func (e *EVPNExporter) repairRouteLocked(bd uint16, st *bdState, key bgp.EVPNMACKey, o rt2Origin) (bgp.EVPNRoute, bool) {
	if key.IPAddr == "" {
		return e.macRouteLocked(st, key, o), true
	}
	cfg := e.irbCfg[bd]
	ip, err := netip.ParseAddr(key.IPAddr)
	if !irbExportReady(cfg) || err != nil {
		return bgp.EVPNRoute{}, false
	}
	r, ok := e.buildIRBHostRouteLocked(st, cfg, key, ip.Unmap())
	r.ESI, r.MobilitySeq, r.AutoESIRoutes = o.esi, o.seq, o.esi != (esiID{})
	return r, ok
}
