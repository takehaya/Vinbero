package cplane

import (
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"
)

type hostFilter map[string]bool

func (f *HostFeed) filters(grants []string, limit int) (map[string]hostFilter, error) {
	if len(grants) == 0 {
		return nil, nil
	}
	if f == nil {
		return nil, fmt.Errorf("observe: no host observation feed")
	}
	filters := map[string]hostFilter{}
	total := 0
	for _, g := range grants {
		topic, key, _ := strings.Cut(g, ":")
		a := filters[topic]
		if a == nil {
			a = hostFilter{}
			filters[topic] = a
		}
		total -= len(a)
		switch topic {
		case "link":
			if !a.expandLink(key, limit-total) {
				return nil, fmt.Errorf("observe %q: use a link name or narrow [0-9] pattern within max_observed_keys (%d)", g, limit)
			}
		case "peer":
			addr, err := netip.ParseAddr(key)
			if f.ReadPeers == nil || err != nil || addr.Unmap().String() != key || len(key) > 64 {
				return nil, fmt.Errorf("observe %q: narrow peer to peer:<neighbor-address> on a host with BGP", g)
			}
			a[key] = true
		case "route":
			name, raw, _ := strings.Cut(key, ":")
			p, err := netip.ParsePrefix(raw)
			if name == "" || len(name) > 63 || err != nil || p.Addr().Is4In6() || p.Masked().String() != raw {
				return nil, fmt.Errorf("observe %q: use route:<vrf>:<exact-prefix> (global for the main table)", g)
			}
			a[key] = true
		default:
			return nil, fmt.Errorf("observe %q: expected link, route or peer", g)
		}
		total += len(a)
		if total > limit {
			return nil, fmt.Errorf("observe: narrow %s grants to max_observed_keys (%d)", topic, limit)
		}
	}
	return filters, nil
}

// A digit class names exactly ten interfaces. A wildcard of unknown
// cardinality cannot satisfy the registration-time bound.
func (f hostFilter) expandLink(name string, limit int) bool {
	const digit = "[0-9]"
	n := strings.Count(name, digit)
	if name == "" || len(name)-4*n >= unix.IFNAMSIZ || strings.ContainsAny(strings.ReplaceAll(name, digit, ""), "[]*?/ :\x00") {
		return false
	}
	if n == 0 {
		f[name] = true
		return len(f) <= limit
	}
	for i := range 10 {
		if !f.expandLink(strings.Replace(name, digit, string(rune('0'+i)), 1), limit) {
			return false
		}
	}
	return true
}
