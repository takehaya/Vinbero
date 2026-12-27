package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
	"github.com/takehaya/vinbero/sdk/go/cplane/servicechain"
)

func init() {
	var controller *servicechain.Controller
	guest.Register(guest.Handlers{
		Configure: func(data []byte) error {
			next, err := servicechain.New(data, &cplane.Client{Host: guest.Host{}}, guest.Log)
			if err == nil {
				controller = next
			}
			return err
		},
		Events: func(events []cplane.Event) []cplane.EventResult { return controller.Update(events) },
	})
}
func main() {}
