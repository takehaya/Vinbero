package cplane

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/prober"
)

func (s Scope) ProbePrefixes() []string {
	var prefixes []string
	for _, p := range s.ProbeDestinations {
		prefixes = append(prefixes, p.String())
	}
	return prefixes
}

type pathMember struct {
	Entry   bpf.HeadendEntry
	Weight  uint16
	Backup  bool
	Dst     netip.Addr
	Transit []netip.Addr
}

type pathSet struct {
	Members    []pathMember
	FailClosed bool
	key        string
}

// Normalize the member order as well as the addresses, defaults and modes.
// The same path set in two declarations has one identity and one flow layout.
func (s *pathSet) normalize() {
	slices.SortFunc(s.Members, func(a, b pathMember) int {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return strings.Compare(string(x), string(y))
	})
	encoded, _ := json.Marshal(s)
	s.key = string(encoded)
}

func (s *pathSet) checkProbes(scope Scope) error {
	if s != nil {
		for _, m := range s.Members {
			if m.Dst.IsValid() && !slices.ContainsFunc(scope.ProbeDestinations, func(prefix netip.Prefix) bool { return prefix.Contains(m.Dst) }) {
				return fmt.Errorf("probe destination %s is outside this plugin's scope", m.Dst)
			}
		}
	}
	return nil
}

func (m *pathMember) setProbe(probe *v1.PluginProbe) error {
	if probe == nil {
		return nil
	}
	dst, err := netip.ParseAddr(probe.Dst)
	if err != nil || !bpf.IsSRv6NodeAddr(dst) {
		return fmt.Errorf("invalid probe destination %q", probe.Dst)
	}
	m.Dst = dst
	if len(probe.Transit) == 0 {
		for _, seg := range m.Entry.Segments[:m.Entry.NumSegments-1] {
			m.Transit = append(m.Transit, netip.AddrFrom16(seg))
		}
		return nil
	}
	if len(probe.Transit) >= bpf.MaxSegments {
		return fmt.Errorf("probe transit exceeds %d segments", bpf.MaxSegments-1)
	}
	for i, seg := range probe.Transit {
		addr, err := netip.ParseAddr(seg)
		if err != nil || !bpf.IsSRv6Segment(i, addr) {
			return fmt.Errorf("invalid probe transit segment %q", seg)
		}
		m.Transit = append(m.Transit, addr)
	}
	return nil
}

func decodeHeadend(in *v1.PluginHeadendEntry, af AddressFamily, src netip.Addr) (declaredHeadend, error) {
	d := declaredHeadend{VRFName: in.GetVrf()}
	if len(in.GetPaths()) == 0 {
		if in.GetFailClosed() {
			return d, fmt.Errorf("fail_closed requires paths")
		}
		var err error
		d.TriggerPrefix, d.Entry, err = DecodeHeadendEntry(in, af, src)
		return d, err
	}
	if len(in.Paths) > bpf.EcmpMaxPaths || len(in.Segments) != 0 || in.Mode != 0 || in.SrcAddr != "" {
		return d, fmt.Errorf("declare at most %d paths instead of segments, mode and src_addr", bpf.EcmpMaxPaths)
	}
	d.paths = &pathSet{FailClosed: in.FailClosed}
	for _, path := range in.Paths {
		if path == nil || path.Tier > 1 || path.Weight > 65535 {
			return d, fmt.Errorf("invalid headend path, tier or weight")
		}
		e := &v1.PluginHeadendEntry{TriggerPrefix: in.TriggerPrefix, Segments: path.Segments, Mode: path.Mode, SrcAddr: path.SrcAddr}
		prefix, entry, err := DecodeHeadendEntry(e, af, src)
		if err != nil {
			return d, err
		}
		if isPluginHeadendSlot(entry.Mode) {
			return d, fmt.Errorf("headend paths require built-in modes")
		}
		m := pathMember{Entry: *entry, Backup: path.Tier == 1, Weight: uint16(max(path.Weight, 1))}
		if err := m.setProbe(path.Probe); err != nil {
			return d, err
		}
		d.TriggerPrefix = prefix
		d.paths.Members = append(d.paths.Members, m)
	}
	d.paths.normalize()
	// A pure reference: the dispatcher gets the mode from the selected path.
	d.Entry = &bpf.HeadendEntry{Mode: d.paths.Members[0].Entry.Mode}
	return d, nil
}

func (s *pathSet) policy() ([]bpf.EcmpPath, uint8) {
	paths := make([]bpf.EcmpPath, len(s.Members))
	var primary uint8
	for i := range s.Members {
		m := &s.Members[i]
		paths[i] = bpf.EcmpPath{Entry: &m.Entry, Weight: m.Weight}
		if !m.Backup {
			primary |= 1 << i
		}
	}
	return paths, primary
}

func (s *pathSet) targets() []prober.Target {
	var targets []prober.Target
	for i, m := range s.Members {
		if m.Dst.IsValid() {
			if targets == nil {
				targets = make([]prober.Target, len(s.Members))
			}
			targets[i] = prober.Target{Dst: m.Dst, Segments: m.Transit}
		}
	}
	for i := range targets {
		targets[i].PathIndex = uint8(i)
	}
	return targets
}
