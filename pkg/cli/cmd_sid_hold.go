package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// sidHoldCommand lists and releases held SID addresses: removed SIDs whose
// address is kept for what they were installed for.
func sidHoldCommand() *cli.Command {
	return &cli.Command{
		Name:  "hold",
		Usage: "List or release held SID addresses",
		Subcommands: []*cli.Command{
			{
				Name:  "list",
				Usage: "List held SID addresses, who may take each back, and until when",
				Action: func(c *cli.Context) error {
					resp, err := clientsFromContext(c).Sid.SidHoldList(context.Background(),
						connect.NewRequest(&v1.SidHoldListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Holds)
					}
					var rows [][]string
					for _, h := range resp.Msg.Holds {
						until := "-" // no end set
						if h.HeldUntil != nil {
							until = h.HeldUntil.AsTime().Local().Format(time.RFC3339)
						}
						rows = append(rows, []string{h.TriggerPrefix, holderOf(h), h.Owner, until})
					}
					printTable([]string{"TRIGGER PREFIX", "HELD FOR", "OWNER", "UNTIL"}, rows)
					return nil
				},
			},
			{
				Name:      "release",
				Usage:     "End the holds of the given addresses now",
				Args:      true,
				ArgsUsage: "PREFIX...",
				Action: func(c *cli.Context) error {
					if c.NArg() == 0 {
						return fmt.Errorf("name at least one held prefix")
					}
					// urfave/cli reads no flag after a positional, so
					// `release PREFIX --help` would release PREFIX and send
					// --help as another prefix. Refuse it before anything is
					// released.
					for _, a := range c.Args().Slice() {
						if strings.HasPrefix(a, "-") {
							return fmt.Errorf("unexpected %q after a prefix: options must come before the prefixes", a)
						}
					}
					resp, err := clientsFromContext(c).Sid.SidHoldRelease(context.Background(),
						connect.NewRequest(&v1.SidHoldReleaseRequest{TriggerPrefixes: c.Args().Slice()}))
					if err != nil {
						return err
					}
					if len(resp.Msg.ReleasedTriggerPrefixes) > 0 {
						fmt.Printf("Released: %s\n", strings.Join(resp.Msg.ReleasedTriggerPrefixes, ", "))
					}
					return reportItemErrors(resp.Msg.Errors)
				},
			},
		},
	}
}

// holderOf names who may take a held address back.
func holderOf(h *v1.SidHold) string {
	if h.Identity == "" || h.Identity == "unknown" {
		return "no one (installer unknown)"
	}
	return h.Identity
}
