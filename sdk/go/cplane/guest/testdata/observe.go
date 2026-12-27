package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
	guest.Register(guest.Handlers{
		Events: func(events []cplane.Event) []cplane.EventResult {
			for _, e := range events {
				guest.Log(cplane.LogInfo, "input "+e.ReplaySource)
			}
			return nil
		},
		Observe: func(events []cplane.Event) {
			for _, e := range events {
				guest.Log(cplane.LogInfo, "observe "+e.Observation.Topic)
			}
		},
	})
}

func main() {}
