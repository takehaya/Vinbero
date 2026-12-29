package apply

import (
	"maps"
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Origins come from the NLRI. A next-hop rewrite can change split horizon
// without changing the election. Both tables have the same admission limits.
type originTable struct {
	segments map[[bpf.ESILen]byte]*segmentOrigins
	paths    int
}

type segmentOrigins struct {
	paths      map[esPathKey]originPath
	refs       map[netip.Addr]int
	mismatch   int
	advertised int
	unverified bool
	warned     bool
	mixed      bool
}

type originPath struct {
	addr       netip.Addr
	mismatch   bool
	advertised bool
}

func (t *originTable) trim(esi [bpf.ESILen]byte) bool {
	s := t.segments[esi]
	if s == nil || (len(t.segments) <= maxTrackedESIs && t.paths <= maxESPaths) {
		return false
	}
	t.paths -= len(s.paths)
	delete(t.segments, esi)
	return true
}

func (s *segmentOrigins) count(p originPath, delta int) {
	if p.mismatch {
		s.mismatch += delta
	}
	if p.advertised {
		s.advertised += delta
	}
}

func (s *segmentOrigins) remove(k esPathKey) (removed, freed bool) {
	old, ok := s.paths[k]
	if !ok {
		return false, false
	}
	delete(s.paths, k)
	s.count(old, -1)
	n := s.refs[old.addr]
	freed = n == maxPathsPerESMember || (n == 1 && len(s.refs) >= maxMembersPerESI)
	s.refs[old.addr]--
	if s.refs[old.addr] == 0 {
		delete(s.refs, old.addr)
	}
	return true, freed
}

func (t *originTable) admit(k esPathKey, p originPath, local bool) bool {
	s := t.segments[k.esi]
	if !local && (t.paths >= maxESPaths || (s == nil && len(t.segments) >= maxTrackedESIs)) {
		return false
	}
	if s == nil {
		if t.segments == nil {
			t.segments = make(map[[bpf.ESILen]byte]*segmentOrigins)
		}
		s = &segmentOrigins{paths: make(map[esPathKey]originPath), refs: make(map[netip.Addr]int)}
		t.segments[k.esi] = s
	}
	n := s.refs[p.addr]
	if (n == 0 && len(s.refs) >= maxMembersPerESI) || (local && n >= maxPathsPerESMember) {
		return false
	}
	s.refs[p.addr]++
	s.paths[k] = p
	s.count(p, 1)
	t.paths++
	return true
}

func (a *Applier) trackOriginLocked(k esPathKey, ev bgp.RouteEvent, local bool) {
	t := &a.evpn.esOrigins
	addr, _ := netip.ParseAddr(ev.EVPN.IPAddr)
	p := originPath{addr, ev.EVPN.DFNonDefault, ev.EVPN.DFEC}
	s := t.segments[k.esi]
	if s != nil {
		if old, ok := s.paths[k]; ok && !ev.IsWithdraw && old.addr == addr {
			if old != p {
				s.count(old, -1)
				s.count(p, 1)
				s.paths[k] = p
			}
			return
		}
		if removed, freed := s.remove(k); removed {
			t.paths--
			if len(s.paths) == 0 {
				delete(t.segments, k.esi)
			}
			if freed {
				a.esRoomFreedLocked(k.esi)
			}
		}
	}
	if ev.IsWithdraw || k.esi == [bpf.ESILen]byte{} {
		return
	}
	if !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" {
		if ev.EVPN.IPAddr != "" {
			a.logger.Warn("invalid RT4 origin", zap.String("origin", ev.EVPN.IPAddr))
		}
		return
	}
	if !t.admit(k, p, local) {
		a.esRefusedLocked(k.esi, local)
		a.logger.Warn("EVPN RT4 origin limit reached", zap.String("esi", bpf.FormatESI(k.esi)))
	}
}

func (t *originTable) candidates(esi [bpf.ESILen]byte, local netip.Addr) []netip.Addr {
	out := []netip.Addr{local}
	if s := t.segments[esi]; s != nil {
		out = slices.AppendSeq(out, maps.Keys(s.refs))
		slices.SortFunc(out, netip.Addr.Compare)
	}
	return slices.Compact(out)
}
