//go:build wasip1

// Command wasm connects the faulty controller to the WASM ABI.
package main

import (
	"github.com/takehaya/vinbero/bench/rq1/plugins/faulty"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
	var current *faulty.Controller
	client := &cplane.Client{Host: guest.Host{}}
	guest.Register(guest.Handlers{
		Configure: func(data []byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			next, err := faulty.New(data, grants, client, guest.Log)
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
