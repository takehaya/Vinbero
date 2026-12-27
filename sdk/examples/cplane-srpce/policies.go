//go:build policies

package main

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

// Keep the apply imports out of the read-only module. The host checks
// them before Configure can inspect the payload.
func init() { client = &cplane.Client{Host: guest.Host{}} }
