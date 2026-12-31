package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf/ringbuf"
)

// FDB event kinds, matching FDB_EVENT_* in src/l2vpn/bum_xdp.h.
// FdbEventRemoteHeld is a frame from a local port whose source MAC has a
// remote entry the XDP learner may not replace (a host that moved here from
// another PE). The FDB watcher writes the local entry over one learned from
// the core, and has the route applier give up a route's entry (MAC
// Mobility) first. The data plane sends it at most once a second per MAC
// (fdb_held_event_map) and 64 times a second per CPU, and for an entry
// learned from the core only on a plain or automatic circuit. FdbEventMove, a local
// MAC that moved to another port, is sent at most 64 times a second per CPU
// (fdb_move_budget_map); the entry moves all the same, and the
// reconciliation re-announces a MAC whose move was not sent.
const (
	FdbEventAdd        uint8 = 1
	FdbEventMove       uint8 = 2
	FdbEventRemoteHeld uint8 = 3
	// FdbEventTCHeld shares the held budget. The bridge may still have
	// the MAC on this port. Check the circuit and RT2 before learning.
	FdbEventTCHeld uint8 = 4
)

const (
	fdbEventSize = 16
	fdbSegment   = 1 << 13
	fdbCoreHeld  = 1 << 14
	fdbDot1AD    = 1 << 15
)

// FdbEvent is an observation from the XDP learner in either BUM mode (struct fdb_event).
type FdbEvent struct {
	BdID      uint16
	MAC       net.HardwareAddr
	Oif       uint32
	Kind      uint8
	PeerIndex uint8        // TC or CoreHeld
	VLAN      uint16       // TC or CoreHeld
	Dot1AD    bool         // TC held only
	Segment   bool         // return on an automatic segment
	CoreHeld  bool         // automatic segment, dynamic remote entry in either mode
	RT2ESI    [ESILen]byte // read by the tc watcher before the route is released
}

// A queued event can use the last report time only if that report saw
// the same return. A different circuit or peer needs its own event.
func (ev FdbEvent) matches(r BpfFdbHeldReport) bool {
	return r.Ifindex == ev.Oif && r.PeerIndex == ev.PeerIndex && r.Kind == ev.Kind &&
		r.VlanId&0xfff == ev.VLAN && (r.VlanId&fdbDot1AD != 0) == ev.Dot1AD &&
		(r.VlanId&fdbCoreHeld != 0) == ev.CoreHeld && (r.VlanId&fdbSegment != 0) == ev.Segment
}

// ErrInvalidFdbEvent means the reader consumed an unrecognized record.
// The next record is ready to read without a retry delay.
var ErrInvalidFdbEvent = errors.New("invalid FDB event")

// ParseFdbEvent decodes one fdb_event_rb record in host byte order.
func ParseFdbEvent(raw []byte) (FdbEvent, error) {
	if len(raw) != fdbEventSize {
		return FdbEvent{}, fmt.Errorf("%w: record size %d", ErrInvalidFdbEvent, len(raw))
	}
	if raw[12] < FdbEventAdd || raw[12] > FdbEventTCHeld {
		return FdbEvent{}, fmt.Errorf("%w: unknown kind %d", ErrInvalidFdbEvent, raw[12])
	}
	vlan := binary.NativeEndian.Uint16(raw[14:])
	return FdbEvent{
		BdID:      binary.NativeEndian.Uint16(raw[0:2]),
		MAC:       net.HardwareAddr(append([]byte(nil), raw[2:8]...)),
		Oif:       binary.NativeEndian.Uint32(raw[8:12]),
		Kind:      raw[12],
		PeerIndex: raw[13],
		VLAN:      vlan & 0xfff,
		Dot1AD:    vlan&fdbDot1AD != 0,
		Segment:   vlan&fdbSegment != 0,
		CoreHeld:  vlan&fdbCoreHeld != 0,
	}, nil
}

// FdbEventReader reads XDP learning events from fdb_event_rb.
type FdbEventReader struct {
	rd *ringbuf.Reader
}

// NewFdbEventReader opens a reader on the collection's learning ring buffer.
func (m *MapOperations) NewFdbEventReader() (*FdbEventReader, error) {
	rd, err := ringbuf.NewReader(m.objs.FdbEventRb)
	if err != nil {
		return nil, fmt.Errorf("open fdb event ring buffer: %w", err)
	}
	return &FdbEventReader{rd: rd}, nil
}

// ErrFdbEventsClosed is returned by Read after Close.
var ErrFdbEventsClosed = errors.New("fdb event reader closed")

// Read blocks for the next event.
func (r *FdbEventReader) Read() (FdbEvent, error) {
	rec, err := r.rd.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return FdbEvent{}, ErrFdbEventsClosed
		}
		return FdbEvent{}, err
	}
	return ParseFdbEvent(rec.RawSample)
}

// Close unblocks a pending Read.
func (r *FdbEventReader) Close() error { return r.rd.Close() }

// ListLocalDynamicFdb returns the MACs the data plane learned on local ports
// of bdID (bdID 0: every BD): dynamic, not remote, and not owned by a
// control-plane writer. The xdp-mode replay and reconciliation read these
// instead of the kernel bridge FDB, which never sees those frames.
func (m *MapOperations) ListLocalDynamicFdb(bdID uint16) (map[uint16][]net.HardwareAddr, error) {
	out := map[uint16][]net.HardwareAddr{}
	var (
		key   FdbKey
		entry FdbEntry
	)
	iter := m.objs.FdbMap.Iterate()
	for iter.Next(&key, &entry) {
		if (bdID != 0 && key.BdId != bdID) || entry.IsRemote != 0 || entry.IsStatic != 0 || entry.Oif == 0 {
			continue
		}
		k := key
		if _, owned, err := m.fdbOwners.Lookup(&k); err != nil {
			return nil, err
		} else if owned {
			continue
		}
		out[key.BdId] = append(out[key.BdId], net.HardwareAddr(append([]byte(nil), key.Mac[:]...)))
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan fdb map: %w", err)
	}
	return out, nil
}
