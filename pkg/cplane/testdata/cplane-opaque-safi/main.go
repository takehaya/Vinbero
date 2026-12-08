// Command cplane-opaque-safi connects opaquecontroller to the WASM ABI for E2E tests.
package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
	"github.com/takehaya/vinbero/sdk/go/cplane/opaquecontroller"
)

func init() {
	var current *opaquecontroller.Controller
	client := &cplane.Client{Host: guest.Host{}}
	guest.Register(guest.Handlers{
		Configure: func(data []byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			next, err := opaquecontroller.New(data, grants, client, guest.Log)
			if err == nil {
				current = next
			}
			return err
		},
		Events: func(events []cplane.Event) []cplane.EventResult { return current.Update(events) },
		Tick:   func(now int64) { current.Tick(now) },
	})
}

func main() {}
