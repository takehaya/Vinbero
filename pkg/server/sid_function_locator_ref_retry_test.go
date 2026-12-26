package server

import (
	"strings"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A locator_ref create with a pinned function is an upsert of the address
// that function names. A client that lost the response repeats the same
// request, and that repeat must succeed for a classic locator too, as it
// already does for uA: the entry at the address is the caller's own.
func TestSidRules_ClassicLocatorRefPinnedRetryIsIdempotent(t *testing.T) {
	s := NewSidFunctionServer(sidRuleMapOps(t), nil, classicLocatorManager(t), zap.NewNop())
	fn := uint32(0x30)
	request := func() *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: "loc1", Function: &fn}}
	}

	first := request()
	if err := s.createOneSidFunction(first); err != nil {
		t.Fatalf("first create: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(first.TriggerPrefix) })

	second := request()
	if err := s.createOneSidFunction(second); err != nil {
		t.Fatalf("the repeat of the same request: %v", err)
	}
	if second.TriggerPrefix != first.TriggerPrefix {
		t.Fatalf("the repeat resolved to %s, want %s", second.TriggerPrefix, first.TriggerPrefix)
	}

	// Another request pinned to the same function is still refused: the
	// repeat is accepted as the caller's own, not as a free function.
	other := &v1.SidFunction{
		Action:     v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X,
		Nexthop:    "fc00:23::1",
		LocatorRef: &v1.LocatorRef{Name: "loc1", Function: &fn},
	}
	err := s.createOneSidFunction(other)
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("another request on the pinned function: err = %v, want a busy-function refusal", err)
	}
}
