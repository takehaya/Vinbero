package resolve_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

type prefixValue struct{ Prefix netip.Prefix }

func TestLongestPrefixExposesBitsOnlyForUsablePrefixes(t *testing.T) {
	known := func(p netip.Prefix) func(prefixValue) resolve.Value[netip.Prefix] {
		return func(prefixValue) resolve.Value[netip.Prefix] { return resolve.Known(p) }
	}
	for name, tc := range map[string]struct {
		field  resolve.Field[prefixValue, netip.Prefix]
		state  resolve.State
		value  int
		reason string
	}{
		"ipv6 prefix":    {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix", Get: known(netip.MustParsePrefix("2001:db8::/32"))}, state: resolve.Present, value: 32},
		"ipv4 prefix":    {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix", Get: known(netip.MustParsePrefix("192.0.2.0/24"))}, state: resolve.Present, value: 24},
		"host prefix":    {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix", Get: known(netip.MustParsePrefix("2001:db8::1/128"))}, state: resolve.Present, value: 128},
		"invalid prefix": {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix", Get: known(netip.Prefix{})}, state: resolve.Invalid, reason: "invalid prefix"},
		"absent": {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix", Get: func(prefixValue) resolve.Value[netip.Prefix] {
			return resolve.Absent[netip.Prefix]("no prefix")
		}}, state: resolve.Invalid, reason: "no prefix"},
		"bad": {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix", Get: func(prefixValue) resolve.Value[netip.Prefix] {
			return resolve.Bad[netip.Prefix]("unreadable")
		}}, state: resolve.Invalid, reason: "unreadable"},
		"nil accessor": {field: resolve.Field[prefixValue, netip.Prefix]{Name: "prefix"}, state: resolve.Invalid, reason: "invalid field accessor"},
		"empty name":   {field: resolve.Field[prefixValue, netip.Prefix]{Get: known(netip.MustParsePrefix("2001:db8::/32"))}, state: resolve.Invalid, reason: "invalid field accessor"},
	} {
		t.Run(name, func(t *testing.T) {
			rank := resolve.LongestPrefix(resolve.Right(tc.field))
			got := rank.Get(prefixValue{})
			// The engine copies the reason into the issue it reports, so an
			// unusable prefix has to say why, in the accessor's words if any.
			if got.State != tc.state || got.Value != tc.value || !strings.Contains(got.Reason, tc.reason) || (got.Reason == "") != (tc.reason == "") {
				t.Fatalf("got %+v, want state=%d value=%d reason containing %q", got, tc.state, tc.value, tc.reason)
			}
		})
	}
}

func TestContainsIndexesMaskedPrefixesAndHostLengths(t *testing.T) {
	for name, candidate := range map[string]netip.Prefix{
		// The accessor need not return a canonical prefix; the index must
		// still hold the masked form so the masked probe keys find it.
		"host bits are masked": netip.MustParsePrefix("2001:db8:1::1/48"),
		// A /128 candidate is only reachable when the full address length is
		// probed.
		"host length is probed": netip.MustParsePrefix("2001:db8:1::7/128"),
	} {
		t.Run(name, func(t *testing.T) {
			rule := vpnRule()
			sid := resolve.Field[vpnRoute, netip.Addr]{Name: "service_sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] {
				return resolve.Known(v.Service.Address)
			}}
			prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] {
				return resolve.Known(v.Prefix)
			}}
			project := rule.Right.Project
			rule.Right.Project = func(entry routes.Entry) resolve.Value[underlayRoute] {
				x := project(entry)
				if x.State == resolve.Present {
					x.Value.Prefix = candidate
				}
				return x
			}
			rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(sid))
			e, p := probeEngine(t, rule)
			e.Update(replay(vpn(t), underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")))
			pairs := p.Results()
			if len(pairs) != 1 || pairs[0].Right.Prefix != candidate {
				t.Fatalf("pairs=%+v status=%+v", pairs, e.Status())
			}
		})
	}
}

func TestContainsRejectsUnusableRightPrefix(t *testing.T) {
	wide := netip.MustParsePrefix("2001:db8::/32")
	narrow := netip.MustParsePrefix("2001:db8:1::/48")
	for name, unusable := range map[string]netip.Prefix{
		"zero prefix":   {},
		"mapped prefix": netip.MustParsePrefix("::ffff:192.0.2.0/120"),
	} {
		t.Run(name, func(t *testing.T) {
			rule := vpnRule()
			sid := resolve.Field[vpnRoute, netip.Addr]{Name: "service_sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] {
				return resolve.Known(v.Service.Address)
			}}
			prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] {
				if v.Prefix == wide {
					return resolve.Known(unusable)
				}
				return resolve.Known(v.Prefix)
			}}
			rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(sid))
			e, p := probeEngine(t, rule)
			e.Update(replay(vpn(t),
				underlay(t, wide.String(), "192.0.2.2", "2001:db8:ffff::1"),
				underlay(t, narrow.String(), "192.0.2.3", "2001:db8:ffff::2")))
			pairs := p.Results()
			if len(pairs) != 1 || pairs[0].Right.Prefix != narrow || !issue(e, "invalid_right_field") {
				t.Fatalf("pairs=%+v status=%+v", pairs, e.Status())
			}
		})
	}
}
