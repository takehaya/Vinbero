package resolve

import "testing"

// All guards against a condition that was never populated. Register rejects
// such a rule through valid=false, so only a directly constructed Condition
// reaches this check.
func TestAllRejectsAnEmptyPredicate(t *testing.T) {
	empty := Condition[int, int]{valid: true}
	ok, reason := All(empty).match(0, 0)
	if ok || reason != "invalid predicate" {
		t.Fatalf("ok=%t reason=%q", ok, reason)
	}
}
