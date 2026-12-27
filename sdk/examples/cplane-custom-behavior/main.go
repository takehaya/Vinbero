// Command cplane-custom-behavior connects the shared controller to the WASM ABI.
package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/customcontroller"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
	var current *customcontroller.Controller
	client := &cplane.Client{Host: guest.Host{}}
	guest.Register(guest.Handlers{
		Configure: func(data []byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			next, err := customcontroller.NewFromConfigure(data, guest.InputFeatures, grants, client, guest.Log)
			if err == nil {
				current = next
			}
			return err
		},
		Observe: func(events []cplane.Event) { current.Observe(events) },
		Events:  func(events []cplane.Event) []cplane.EventResult { return current.Update(events) },
		Tick:    func(now int64) { current.Tick(now) },
	})
}

func main() {}
