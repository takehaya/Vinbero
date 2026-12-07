package cli

import (
	"context"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
)

func srPolicyDefFromFlags(c *cli.Context) (*v1.SrPolicyDef, error) {
	color, err := uint32Flag(c, "color")
	if err != nil {
		return nil, err
	}
	preference, err := uint32Flag(c, "preference")
	if err != nil {
		return nil, err
	}
	return &v1.SrPolicyDef{
		Color:      color,
		Endpoint:   c.String("endpoint"),
		Segments:   csvFlag(c.String("segments")),
		Preference: preference,
		Advertise:  c.Bool("advertise"),
	}, nil
}

func srPolicyCommand() *cli.Command {
	defFlags := []cli.Flag{
		&cli.UintFlag{Name: "color", Required: true, Usage: "SR Policy color (matched by the Color Extended Community)"},
		&cli.StringFlag{Name: "endpoint", Required: true, Usage: "Endpoint IPv6 (= egress PE BGP next hop)"},
		&cli.StringFlag{Name: "segments", Required: true, Usage: "Comma-separated transport SRv6 SIDs, e.g. fd00:2::1,fd00:2::2"},
		&cli.UintFlag{Name: "preference", Value: 0, Usage: "Candidate path preference (0 = RFC default 100)"},
		&cli.BoolFlag{Name: "advertise", Usage: "Also advertise this policy into BGP (SAFI 73) using bgp.global.next_hop. update is a full replace: omitting --advertise withdraws a previously advertised policy, so pass it again to keep advertising"},
	}
	keyFlags := []cli.Flag{
		&cli.UintFlag{Name: "color", Required: true, Usage: "SR Policy color"},
		&cli.StringFlag{Name: "endpoint", Required: true, Usage: "Endpoint IPv6"},
	}
	return &cli.Command{
		Name:    "sr-policy",
		Aliases: []string{"srp"},
		Usage:   "Manage SR Policies for color-based steering",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Define a local SR Policy and install it into the data plane",
				Flags: defFlags,
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					policy, err := srPolicyDefFromFlags(c)
					if err != nil {
						return err
					}
					resp, err := clients.SrPolicy.SrPolicyCreate(context.Background(),
						connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: []*v1.SrPolicyDef{policy}}))
					if err != nil {
						return err
					}
					return reportSingle(resp.Msg.Errors, "SR Policy", "created")
				},
			},
			{
				Name:  "update",
				Usage: "Replace a local SR Policy's transport / preference",
				Flags: defFlags,
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					policy, err := srPolicyDefFromFlags(c)
					if err != nil {
						return err
					}
					resp, err := clients.SrPolicy.SrPolicyUpdate(context.Background(),
						connect.NewRequest(&v1.SrPolicyUpdateRequest{Policies: []*v1.SrPolicyDef{policy}}))
					if err != nil {
						return err
					}
					return reportSingle(resp.Msg.Errors, "SR Policy", "updated")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a local SR Policy (BGP-learned policies are read-only)",
				Flags: keyFlags,
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					color, err := uint32Flag(c, "color")
					if err != nil {
						return err
					}
					resp, err := clients.SrPolicy.SrPolicyDelete(context.Background(),
						connect.NewRequest(&v1.SrPolicyDeleteRequest{Keys: []*v1.SrPolicyKey{{
							Color:    color,
							Endpoint: c.String("endpoint"),
						}}}))
					if err != nil {
						return err
					}
					return reportSingle(resp.Msg.Errors, "SR Policy", "deleted")
				},
			},
			{
				Name:  "list",
				Usage: "List SR Policies (local + BGP-learned)",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.SrPolicy.SrPolicyList(context.Background(),
						connect.NewRequest(&v1.SrPolicyListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Entries)
					}
					headers := []string{"COLOR", "ENDPOINT", "POLICY_ID", "ORIGIN", "PREF", "ACTIVE", "SEGMENTS"}
					var rows [][]string
					for _, e := range resp.Msg.Entries {
						if len(e.Candidates) == 0 {
							rows = append(rows, []string{
								fmt.Sprintf("%d", e.Color), e.Endpoint, fmt.Sprintf("%d", e.PolicyId),
								"-", "-", "-", "(awaiting candidate)",
							})
							continue
						}
						for _, cand := range e.Candidates {
							active := ""
							if cand.Active {
								active = "*"
							}
							rows = append(rows, []string{
								fmt.Sprintf("%d", e.Color), e.Endpoint, fmt.Sprintf("%d", e.PolicyId),
								formatSRPolicyOrigin(cand.Origin),
								fmt.Sprintf("%d", cand.Preference),
								active,
								strings.Join(cand.Segments, ","),
							})
						}
					}
					printTable(headers, rows)
					return nil
				},
			},
		},
	}
}

func formatSRPolicyOrigin(o v1.SrPolicyOrigin) string {
	return formatProtoEnum(o, "SR_POLICY_ORIGIN_")
}
