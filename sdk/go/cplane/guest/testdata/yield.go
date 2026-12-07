package main

import (
	"runtime"
	"strconv"
	"sync/atomic"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

// runs counts how often a goroutine other than the one serving the export
// call got the CPU. The garbage collector's background workers are such
// goroutines, so this is the scheduling they depend on.
var runs atomic.Int64

func init() {
	guest.Register(guest.Handlers{
		Configure: func([]byte) error {
			go func() {
				for {
					runs.Add(1)
					runtime.Gosched()
				}
			}()
			return nil
		},
		// The handlers never block, like a plugin doing pure computation.
		Events: func([]cplane.Event) []cplane.EventResult {
			guest.Log(cplane.LogInfo, strconv.FormatInt(runs.Load(), 10))
			return nil
		},
		Tick: func(int64) { guest.Log(cplane.LogInfo, strconv.FormatInt(runs.Load(), 10)) },
	})
}

func main() {}
