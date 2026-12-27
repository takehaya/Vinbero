package cplane

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// Swap out the set before reading. Hints during a read belong to the
// next pass, even when they concern a key being read right now.
func (f *HostFeed) refresh(ctx context.Context, now time.Time, nextDump map[uint32]time.Time) {
	dirty, seq := f.takeDirty(ctx, now, nextDump)
	if len(dirty) == 0 {
		return
	}
	values := f.read(ctx, dirty, now, nextDump)
	if ctx.Err() == nil {
		f.deliver(dirty, values, seq)
	}
}

type hostValues map[*hostEntry]proto.Message

func (f *HostFeed) takeDirty(ctx context.Context, now time.Time, nextDump map[uint32]time.Time) (map[*hostEntry]bool, uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// A cancelled reader must leave a new registration's work for its successor.
	if ctx.Err() != nil {
		return nil, 0
	}
	// A dump can still see the old routes just after a device event.
	// Coalesce a second read after the burst, as the local watcher does.
	settled := !f.settle.IsZero() && !now.Before(f.settle)
	if f.allRoutes {
		f.settle = now.Add(200 * time.Millisecond)
	} else if settled {
		f.settle = time.Time{}
	}
	if f.all || f.allRoutes || settled {
		for _, e := range f.entries {
			if _, waiting := f.dirty[e]; f.all || e.topic == "route" && !waiting {
				f.dirty[e] = true
			}
		}
		f.all, f.allRoutes = false, false
	}
	if len(f.dirty) == 0 {
		return nil, 0
	}
	dirty, seq := f.dirty, f.seq
	f.dirty = map[*hostEntry]bool{}
	// A fresh hint sets the flag even if it arrived during the read.
	for e, hinted := range dirty {
		if !hinted && now.Before(nextDump[e.table]) {
			f.dirty[e] = false
			delete(dirty, e)
		}
	}
	return dirty, seq
}

func (f *HostFeed) read(ctx context.Context, dirty map[*hostEntry]bool, now time.Time, nextDump map[uint32]time.Time) hostValues {
	values := hostValues{}
	pending := unresolvedRoutes{}
	peers := map[string]*bgp.PeerStatus{}
	for e := range dirty {
		if ctx.Err() != nil {
			return nil
		}
		switch e.topic {
		case "peer":
			peers[e.key] = nil
		case "link":
			f.readLink(e, values)
		case "route":
			f.readPrefix(e, values, pending)
		}
	}
	if len(peers) > 0 && f.readPeers(ctx, peers, now) {
		for e := range dirty {
			if e.topic == "peer" {
				values[e] = observedPeer(peers[e.key])
			}
		}
	}
	maps.DeleteFunc(nextDump, func(_ uint32, t time.Time) bool { return !now.Before(t) })
	for table, wanted := range pending {
		if _, cooling := nextDump[table]; !cooling {
			nextDump[table] = time.Now().Add(time.Second)
			f.fallback(table, wanted, values)
		}
	}
	return values
}

// An omitted result stays dirty, just as it does after a failed read.
func (f *HostFeed) readPeers(ctx context.Context, peers map[string]*bgp.PeerStatus, now time.Time) bool {
	if len(peers) > bgp.PeerFilterLimit {
		if now.Before(f.nextPeerList) {
			return false
		}
		f.nextPeerList = time.Now().Add(time.Second)
	}
	return f.ReadPeers(ctx, peers) == nil
}

func (f *HostFeed) deliver(dirty map[*hostEntry]bool, values hostValues, seq uint64) {
	batches := map[*observations][]hostUpdate{}
	for e := range dirty {
		msg, ok := values[e]
		var value []byte
		if msg != nil {
			value, _ = proto.Marshal(msg)
		}
		f.mu.Lock()
		if !ok && len(e.observers) > 0 && !f.dirty[e] {
			f.dirty[e] = e.topic != "route"
		}
		if ok {
			for w, first := range e.observers {
				if w.seq <= seq && (first || !sameObservation(e.value, value)) {
					batches[w.o] = append(batches[w.o], hostUpdate{w, e.key, value, first})
					e.observers[w] = false
				}
			}
			e.value = value
		}
		f.mu.Unlock()
	}
	for o, b := range batches {
		o.applyHost(b)
	}
}

func (f *HostFeed) readLink(e *hostEntry, values hostValues) {
	f.mu.Lock()
	version := f.linkVersion
	f.mu.Unlock()
	l, err := f.link(e.key)
	var missing netlink.LinkNotFoundError
	if err != nil && !errors.As(err, &missing) && !errors.Is(err, unix.ENODEV) {
		return
	}
	index := 0
	values[e] = nil
	if err == nil && l.Attrs().Name == e.key {
		a := l.Attrs()
		index = a.Index
		values[e] = &v1.PluginLinkState{Oper: a.OperState.String(), Ifindex: uint32(index)}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(e.observers) == 0 {
		return
	}
	// Until we know its index the new name in a rename may not match.
	if index != 0 && index != e.index && version != f.linkVersion {
		f.dirty[e] = true
	}
	f.setIndexLocked(e, index)
}

func observedPeer(p *bgp.PeerStatus) proto.Message {
	if p == nil || p.SessionState == "" {
		return nil
	}
	return &v1.PluginPeerState{State: p.SessionState}
}
