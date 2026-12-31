package bpf

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A broadcast through a devmap sends a copy to every member, but generic XDP
// (dev_map_redirect_multi) stops at the first member the kernel refuses
// (xdp_ok_fwd_dev): a device without IFF_UP, or a frame longer than the
// device's MTU. The members after it in the walk get no copy. So in generic
// XDP the sync leaves a device that is down out of a BD's devmaps, AC or flood
// slot uplink, and puts it back when it comes up; it warns about MTUs it
// cannot fix. A carrier loss alone does not stop the walk. Native XDP passes
// over a refused member, so there a member that is down stays in and gets its
// copies as soon as it is up, also while vinberod is stopped under graceful
// restart, when nothing rebuilds the devmaps (in generic XDP, a member that
// goes down then ends the broadcast until the next start, as before).

// MemberLink is what a link event says of a device: whether it is up
// (IFF_UP) and its MTU.
type MemberLink struct {
	Ifindex uint32
	Up      bool
	MTU     int
}

// memberState is what a build read of a member device. A device the lookup
// could not read counts as up with an unknown MTU (0). A gone AC is left out
// as one that is down is. Its link event when it is back,
// or the removal of its circuit, rebuilds the BD (the kernel sends a link
// event that clears IFF_UP before it deletes a device that is up). A gone
// uplink is left out by the build (populateBDDevmapsLocked). Any other
// failure keeps the device in, as before the check.
type memberState struct {
	up     bool
	mtu    int
	gone   bool // the kernel has no such device
	unread bool // a lookup error did not establish whether the device exists
}

// memberLocked returns the state of a device the BD's build sends to, and
// indexes the BD under it, so a change of the device rebuilds only its BDs
// (LinksChanged). One read per device and rebuild round (s.round).
func (s *BumDevmapSync) memberLocked(bd uint16, ifindex uint32) memberState {
	st, ok := s.round[ifindex]
	if !ok {
		st = s.readMember(ifindex)
		if s.round != nil {
			s.round[ifindex] = st
		}
	}
	bds := s.memberBDs[ifindex]
	if bds == nil {
		bds = map[uint16]memberState{}
		s.memberBDs[ifindex] = bds
	}
	// A later MTU or uplink check must not overwrite the AC's
	// last confirmed state when this round's lookup failed.
	if _, indexed := bds[bd]; !indexed {
		bds[bd] = st
		s.bdMembers[bd] = append(s.bdMembers[bd], ifindex)
	}
	return st
}

func (s *BumDevmapSync) readMember(ifindex uint32) memberState {
	l, err := s.linkByIndex(int(ifindex))
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return memberState{up: true, gone: true}
	}
	if err != nil {
		s.logger.Debug("xdp BUM: cannot read a member device; it stays in the devmap",
			zap.Uint32("ifindex", ifindex), zap.Error(err))
		return memberState{up: true, unread: true}
	}
	a := l.Attrs()
	return memberState{up: a.RawFlags&unix.IFF_UP != 0, mtu: a.MTU}
}

// unindexBDLocked forgets the member devices of a BD, and returns what its
// last build read of them; its next build indexes them again.
func (s *BumDevmapSync) unindexBDLocked(bd uint16) map[uint32]memberState {
	prev := make(map[uint32]memberState, len(s.bdMembers[bd]))
	for _, ifindex := range s.bdMembers[bd] {
		bds := s.memberBDs[ifindex]
		prev[ifindex] = bds[bd]
		delete(bds, bd)
		if len(bds) == 0 {
			delete(s.memberBDs, ifindex)
		}
	}
	delete(s.bdMembers, bd)
	return prev
}

// refusedLocked reports whether a broadcast must leave out a member in
// state st: in generic XDP, one that is down would end it.
func (s *BumDevmapSync) refusedLocked(st memberState) bool {
	return !s.native && !st.up
}

// upACsLocked returns the AC devices of the BD the devmaps hold, in order:
// those that exist and are not refused (refusedLocked). gone reports an AC
// whose device is gone. prev is what the BD's last build read
// (unindexBDLocked): an AC left out for being down or back is logged once.
func (s *BumDevmapSync) upACsLocked(bd uint16, ifindexes []uint32, prev map[uint32]memberState) (up []uint32, gone bool) {
	up = make([]uint32, 0, len(ifindexes))
	for _, ifindex := range ifindexes {
		st := s.memberLocked(bd, ifindex)
		was, had := prev[ifindex]
		if st.unread && was.gone {
			// Try the insertion as usual, but keep the warning until
			// the device is known to be back.
			s.memberBDs[ifindex][bd] = was
		}
		switch {
		case !s.refusedLocked(st) && !st.gone:
			up = append(up, ifindex)
		case st.gone:
			gone = true
		}
		switch {
		case s.released:
		case st.gone && !was.gone:
			s.logger.Warn("xdp BUM: an AC device is gone; leaving it out of the bridge domain's devmaps",
				zap.Uint16("bd_id", bd), zap.Uint32("ifindex", ifindex))
		case s.native: // native XDP keeps devices that are down
		case !st.up && (!had || was.up):
			s.logger.Info("xdp BUM: an AC is down; it is left out of the bridge domain's devmaps until it comes up",
				zap.Uint16("bd_id", bd), zap.Uint32("ifindex", ifindex))
		case st.up && !st.gone && had && !was.up:
			s.logger.Info("xdp BUM: an AC is up again; it is back in the bridge domain's devmaps",
				zap.Uint16("bd_id", bd), zap.Uint32("ifindex", ifindex))
		}
	}
	return up, gone
}

// errUplinkDown leaves out a flood slot whose uplink is down.
func errUplinkDown(ifindex uint32) error {
	return fmt.Errorf("its uplink %d is down, and a broadcast in generic XDP stops at a member that is down", ifindex)
}

// LinksChanged rebuilds the BDs that send to a device whose IFF_UP or MTU
// differs from what each one's last build read. The device watch calls it for
// each link event and with every device at its sweep; a device no xdp-mode
// BD uses costs a map lookup.
func (s *BumDevmapSync) LinksChanged(links ...MemberLink) {
	s.mu.Lock()
	var bds []uint16
	for _, l := range links {
		now := memberState{up: l.Up, mtu: l.MTU}
		for bd, read := range s.memberBDs[l.Ifindex] {
			if read != now && !slices.Contains(bds, bd) {
				bds = append(bds, bd)
			}
		}
	}
	if len(bds) == 0 {
		s.mu.Unlock()
		return
	}
	slices.Sort(bds)
	err := s.syncBDsLocked(bds)
	s.mu.Unlock()
	if err != nil {
		s.logger.Warn("xdp BUM: devmap rebuild after a link change failed", zap.Uint16s("bd_ids", bds), zap.Error(err))
	}
}

// checkMTULocked warns, once per finding, when a member of the BD's flood
// has a smaller MTU than one of its ACs: a frame of the AC's size stops a
// generic XDP broadcast at that member. acs are the AC devices in the
// devmaps, slots the flood slots.
func (s *BumDevmapSync) checkMTULocked(bd uint16, acs []uint32, slots []bumSlot) {
	var big, small uint32
	var bigMTU, smallMTU int
	note := func(ifindex uint32, ac bool) {
		mtu := s.memberLocked(bd, ifindex).mtu
		if mtu == 0 {
			return
		}
		if ac && mtu > bigMTU {
			big, bigMTU = ifindex, mtu
		}
		if smallMTU == 0 || mtu < smallMTU {
			small, smallMTU = ifindex, mtu
		}
	}
	for _, ifindex := range acs {
		note(ifindex, true)
	}
	for _, sl := range slots {
		note(sl.uplink, false)
	}
	msg := ""
	if smallMTU < bigMTU {
		msg = fmt.Sprintf("%d/%d<%d/%d", small, smallMTU, big, bigMTU)
	}
	prev := s.mtuWarned[bd]
	switch {
	case msg == prev:
	case msg == "":
		delete(s.mtuWarned, bd)
		s.logger.Info("xdp BUM: the MTUs of the bridge domain's members no longer differ", zap.Uint16("bd_id", bd))
	default:
		s.mtuWarned[bd] = msg
		s.logger.Warn("xdp BUM: a member of the bridge domain has a smaller MTU than one of its ACs; "+
			"a broadcast frame longer than it does not reach it, and in generic XDP not the members after it either",
			zap.Uint16("bd_id", bd), zap.Uint32("ifindex", small), zap.Int("mtu", smallMTU),
			zap.Uint32("ac_ifindex", big), zap.Int("ac_mtu", bigMTU))
	}
}
