//go:build wasm

// Command cplane-color-steer declares SR Policy candidates from locator routes.
package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/colorsteer"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
	c := colorsteer.New(&cplane.Client{Host: guest.Host{}}, guest.Log)
	guest.Register(guest.Handlers{Events: c.Update, Tick: c.Tick})
}

func main() {}
