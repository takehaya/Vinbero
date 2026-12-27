// Command cplane-anycast connects the anycast controller to the WASM ABI.
package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/anycast"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
	var current *anycast.Controller
	client := &cplane.Client{Host: guest.Host{}}
	guest.Register(guest.Handlers{
		Configure: func(data []byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			next, err := anycast.New(data, grants, client, guest.Log)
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
