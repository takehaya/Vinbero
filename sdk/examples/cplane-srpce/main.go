package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
	"github.com/takehaya/vinbero/sdk/go/cplane/srpce"
)

var client *cplane.Client

func init() {
	var current *srpce.Controller
	guest.Register(guest.Handlers{
		Configure: func(config []byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			next, err := srpce.NewWithClient(config, guest.InputFeatures(), guest.Log, grants, client)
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
