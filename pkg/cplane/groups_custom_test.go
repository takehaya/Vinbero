package cplane

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

const customGroupsConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true}}`

// The custom behavior with headend_groups steers what the policy lets
// through, rewrites only the entry of a route that changed, removes an
// entry on a withdrawal, and a replay removes the entries of routes it no
// longer holds. It ends where the composition ends with the same events.
func TestCustomBehaviorDeclaresGroups(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		var final [2]any
		for i, config := range []string{customGroupsConfig, customInputConfig} {
			m, src, ops, _ := customInputManagerWith(t, backend, customInputPolicy(16, 0), config)
			src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
			src.emit("custom-behavior", customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false))
			src.emit("custom-behavior", customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:1", false))
			waitDelivered(t, m, "custom-behavior")
			ops.takeWrites()
			src.emit("custom-behavior", customInputRoute(t, "10.1.1.0/24", "fd00:3::2", "65000:1", false))
			waitDelivered(t, m, "custom-behavior")
			if writes := ops.takeWrites(); config == customGroupsConfig && !reflect.DeepEqual(writes, []string{"create v4 10.1.1.0/24"}) {
				t.Fatalf("writes for one changed route: %v", writes)
			}
			src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "", "", true))
			waitDelivered(t, m, "custom-behavior")
			src.setRib(customInputRoute(t, "10.1.1.0/24", "fd00:3::2", "65000:1", false))
			m.snapshot(m.plugins["custom-behavior"])
			waitDelivered(t, m, "custom-behavior")
			if got := sortedV4(ops); len(got) != 1 || !strings.HasPrefix(got[0], "10.1.1.0/24") {
				t.Fatalf("%s: entries %v, want only 10.1.1.0/24", config, got)
			}
			st, _ := m.StatsFor("custom-behavior")
			if st.OutputFailure != "" || st.PendingDeclarations != 0 || !st.InputReady {
				t.Fatalf("%s: stats %+v", config, st)
			}
			final[i] = ops.snapshotV4()
			m.Close(context.Background())
		}
		if !reflect.DeepEqual(final[0], final[1]) {
			t.Fatalf("groups end with %v, the composition with %v", final[0], final[1])
		}
	})
}
