package demux

import (
	"fmt"
	"sync"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// Consumers come and go while the subscription goroutine is delivering.
// Adding or removing one must not lose or duplicate an event for the
// consumers that stay.
func TestDispatchConcurrentWithRegistration(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	var stable collector
	if _, err := d.RegisterBuiltin("applier", nil, stable.handle); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Register("plugin", nil, stable.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	const routes = 32
	var deliveries sync.WaitGroup
	for i := 0; i < routes; i++ {
		deliveries.Add(1)
		go func(i int) {
			defer deliveries.Done()
			src.emit(vpnEventFrom("192.0.2.1", "65000:1", fmt.Sprintf("10.%d.0.0/24", i), 0x0013))
		}(i)
	}

	stop := make(chan struct{})
	var churn sync.WaitGroup
	for i := 0; i < 4; i++ {
		churn.Add(1)
		go func() {
			defer churn.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				cancel, err := d.Register("transient", []bgp.Family{bgp.FamilyVPNv4}, func(bgp.RouteEvent) {})
				if err != nil {
					t.Error(err)
					return
				}
				cancel()
			}
		}()
	}

	deliveries.Wait()
	close(stop)
	churn.Wait()

	// Two stable consumers see every route exactly once.
	if got, want := stable.len(), routes*2; got != want {
		t.Fatalf("stable consumers saw %d events, want %d", got, want)
	}
}
