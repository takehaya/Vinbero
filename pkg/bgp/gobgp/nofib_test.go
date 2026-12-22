package gobgp_test

import (
	"net/netip"

	"github.com/takehaya/vinbero/pkg/fib"
)

// noFIB is an empty kernel FIB for tests that receive no unicast route. An
// applier removes the routes an earlier run left, and these tests run in the
// host's network namespace, where a running vinberod may have its own.
type noFIB struct{}

func (noFIB) Add(fib.Route) error        { return nil }
func (noFIB) Delete(netip.Prefix) error  { return nil }
func (noFIB) List() ([]fib.Route, error) { return nil, nil }
