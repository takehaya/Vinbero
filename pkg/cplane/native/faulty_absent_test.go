//go:build !faultinject

package native

import "testing"

// The fault-injection controller is linked only by its build tag.
func TestFaultyIsNotInTheDefaultCatalog(t *testing.T) {
	if _, ok := Lookup("faulty"); ok {
		t.Fatal("a daemon built without -tags faultinject offers the faulty controller")
	}
}
