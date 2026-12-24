package resolve_test

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
)

// Prefix lengths are visited longest first, as a walk from the address's bit
// length down to /0 meets them, so the issues of one left path come in that
// order.
func TestContainsVisitsLengthsLongestFirst(t *testing.T) {
	rule := vpnRule()
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	rank := resolve.Field[underlayRoute, int]{Name: "failing_rank", Get: func(v underlayRoute) resolve.Value[int] {
		return resolve.Bad[int]("rank of " + v.Prefix.String())
	}}
	rule.Rank = &rank
	rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(resolve.Field[vpnRoute, netip.Addr]{Name: "sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] {
		return resolve.Known(v.Service.Address)
	}}))
	e, _ := probeEngine(t, rule)
	e.Update(replay(vpn(t),
		underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1"),
		underlay(t, "2001:db8:1::/48", "192.0.2.3", "2001:db8:ffff::2"),
		underlay(t, "2001:db8:1::/40", "192.0.2.4", "2001:db8:ffff::3")))
	var got []string
	for _, i := range e.Status().Issues {
		if i.Code == "invalid_rank" {
			got = append(got, i.Reason)
		}
	}
	want := []string{"failing_rank: state=2 rank of 2001:db8:1::/48", "failing_rank: state=2 rank of 2001:db8::/40", "failing_rank: state=2 rank of 2001:db8::/32"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("invalid_rank issues %q, want %q", got, want)
	}
}
