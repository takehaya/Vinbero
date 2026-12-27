//go:build wasm

// Command cplane-l4lb builds the backend table of plugin_l4lb.
package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest/query"
	"github.com/takehaya/vinbero/sdk/go/cplane/l4lb"
)

func init() {
	var c *l4lb.Controller
	guest.Register(guest.Handlers{
		Configure: func([]byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			c, err = l4lb.New(grants, &cplane.Client{Host: query.Host{}}, guest.Log)
			return err
		},
		Events: func(events []cplane.Event) []cplane.EventResult { return c.Update(events) },
		Tick:   func(now int64) { c.Tick(now) },
	})
}

func main() {}
