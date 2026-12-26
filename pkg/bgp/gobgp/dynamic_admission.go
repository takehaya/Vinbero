package gobgp

import (
	"context"
	"errors"
	"net/netip"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
)

// GoBGP matches the longest range before reporting a peer event. Omitting a
// pending range would admit its peers through a shorter range. Split only
// ancestors of exclusions, registering the remaining CIDRs under their
// original group. Vinbero still counts peers against the original range.
//
// The split points are fixed before any ranges are added. Each edit visits
// only the affected pieces, stopping at a more specific declaration. Nothing
// here runs on a peer event. Session.adminMu protects these maps.
type dynamicAdmission struct {
	split  map[netip.Prefix]bool
	groups map[netip.Prefix]string // empty group reserves a pending range
	held   map[netip.Prefix]bool   // addresses whose static hold failed
}

// ExcludeDynamicAtBoot reserves a pending range or a single address before
// the first AddDynamicNeighbor. A static address wins even over a host range.
// A stopped session has nothing to exclude.
func (s *Session) ExcludeDynamicAtBoot(p netip.Prefix, peer bool) {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.srvMu.Lock()
	if s.server != nil && s.admission == nil {
		s.admission = &dynamicAdmission{
			split:  make(map[netip.Prefix]bool),
			groups: make(map[netip.Prefix]string),
			held:   make(map[netip.Prefix]bool),
		}
	}
	d := s.admission
	s.srvMu.Unlock()
	if d == nil {
		return
	}
	if peer {
		d.held[p] = true
	} else {
		d.groups[p] = ""
	}
	for bits := p.Bits() - 1; bits >= 0; bits-- {
		parent := netip.PrefixFrom(p.Addr(), bits).Masked()
		if d.split[parent] {
			break
		}
		d.split[parent] = true
	}
}

func (d *dynamicAdmission) coveringGroup(p netip.Prefix) string {
	for bits := p.Bits(); bits >= 0; bits-- {
		if group, ok := d.groups[netip.PrefixFrom(p.Addr(), bits).Masked()]; ok {
			return group
		}
	}
	return ""
}

// pieces returns the fragments of p whose owner changes when p changes.
// A child with its own declaration is independent of the parent.
func (d *dynamicAdmission) pieces(p netip.Prefix, out []netip.Prefix) []netip.Prefix {
	if d.held[p] {
		return out
	}
	if !d.split[p] {
		return append(out, p)
	}
	left := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	addr, _ := netip.AddrFromSlice(b)
	right := netip.PrefixFrom(addr, left.Bits())
	for _, child := range [...]netip.Prefix{left, right} {
		if _, ok := d.groups[child]; !ok {
			out = d.pieces(child, out)
		}
	}
	return out
}

func (d *dynamicAdmission) change(ctx context.Context, srv *gobgpsrv.BgpServer, p netip.Prefix, old, group string) error {
	// Unsplit ranges below a fragment keep GoBGP's own longest match.
	if d == nil || (!d.split[p] && !d.held[p] && !d.boundary(p)) {
		return replaceFragment(ctx, srv, p, old, group)
	}
	prev, existed := d.groups[p]
	before := d.coveringGroup(p)
	if group == "" {
		delete(d.groups, p)
	} else {
		d.groups[p] = group
	}
	after := d.coveringGroup(p)
	if before == after {
		return nil
	}
	if err := replaceFragments(ctx, srv, d.pieces(p, nil), before, after); err != nil {
		if existed {
			d.groups[p] = prev
		} else {
			delete(d.groups, p)
		}
		return err
	}
	return nil
}

func (d *dynamicAdmission) boundary(p netip.Prefix) bool {
	return p.Bits() == 0 || d.split[netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()]
}

func replaceFragments(ctx context.Context, srv *gobgpsrv.BgpServer, pieces []netip.Prefix, before, after string) error {
	for i, p := range pieces {
		if err := replaceFragment(ctx, srv, p, before, after); err != nil {
			var rollback error
			for _, q := range pieces[:i] {
				rollback = errors.Join(rollback, replaceFragment(context.WithoutCancel(ctx), srv, q, after, before))
			}
			return errors.Join(err, rollback)
		}
	}
	return nil
}

func replaceFragment(ctx context.Context, srv *gobgpsrv.BgpServer, p netip.Prefix, before, after string) error {
	add := func(ctx context.Context, group string) error {
		return srv.AddDynamicNeighbor(ctx, &gobgpapi.AddDynamicNeighborRequest{
			DynamicNeighbor: &gobgpapi.DynamicNeighbor{Prefix: p.String(), PeerGroup: group},
		})
	}
	if before != "" {
		if err := srv.DeleteDynamicNeighbor(ctx, &gobgpapi.DeleteDynamicNeighborRequest{Prefix: p.String(), PeerGroup: before}); err != nil {
			return err
		}
	}
	if after != "" {
		if err := add(ctx, after); err != nil {
			if before != "" {
				return errors.Join(err, add(context.WithoutCancel(ctx), before))
			}
			return err
		}
	}
	return nil
}

// releasePeer drops a fallback exclusion without deleting a live peer that
// happens to share the address. The caller holds adminMu.
func (d *dynamicAdmission) releasePeer(ctx context.Context, srv *gobgpsrv.BgpServer, neighbor string) (bool, error) {
	if d == nil {
		return false, nil
	}
	addr, err := netip.ParseAddr(neighbor)
	if err != nil {
		return false, nil
	}
	host := netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
	if !d.held[host] {
		return false, nil
	}
	if group := d.coveringGroup(host); group != "" {
		if err := replaceFragment(ctx, srv, host, "", group); err != nil {
			return true, err
		}
	}
	delete(d.held, host)
	return true, nil
}
