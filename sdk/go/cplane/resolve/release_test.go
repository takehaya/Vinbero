package resolve_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

// The probe cache lives for one evaluation only: neither a complete nor an
// exhausted evaluation leaves index buckets or cache storage on the plan,
// where they would stay until the next replay.
func TestContainsReleasesTheProbeCacheAfterEvaluation(t *testing.T) {
	// At 3 the budget runs out after the probe, on the candidate match.
	for name, work := range map[string]int{"complete": 0, "exhausted": 3} {
		t.Run(name, func(t *testing.T) {
			e, p := engine(t, routes.Limits{}, resolve.Limits{MaxWork: work})
			e.Update(replay(vpn(t), underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")))
			if (work == 0) != e.Status().Ready || resolve.ProbeLookups(p) != 1 {
				t.Fatalf("status=%+v lookups=%d", e.Status(), resolve.ProbeLookups(p))
			}
			if resolve.ProbeRetained(p) {
				t.Fatal("the probe cache outlived its evaluation")
			}
		})
	}
}
