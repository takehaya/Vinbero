//go:build wasm

// Command cplane-color-steer declares SR Policy candidates from locator routes.
package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/colorsteer"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
	var c *colorsteer.Controller
	guest.Register(guest.Handlers{
		Configure: func([]byte) error {
			grants, err := guest.Grants()
			if err != nil {
				return err
			}
			c, err = colorsteer.New(grants, &cplane.Client{Host: guest.Host{}}, guest.Log)
			return err
		},
		Events: func(events []cplane.Event) []cplane.EventResult { return c.Update(events) },
		Tick:   func(now int64) { c.Tick(now) },
	})
}

func main() {}
