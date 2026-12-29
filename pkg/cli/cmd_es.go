package cli

import (
	"context"
	"fmt"
	"os"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
)

// esiUsage is the help of every flag that takes a new ESI. The daemon refuses
// any other form, because BGP peers drop the session on it.
const esiUsage = "RFC 7432 Ethernet Segment Identifier: 10 colon-separated hex octets, the type first. " +
	"Type 0: any 9 octets. " +
	"Type 1 (LACP) and 2 (bridge): 6-octet MAC, 2 octets (port key or priority), last octet 00. " +
	"Type 3 (MAC): 6-octet MAC, 3-octet local discriminator. " +
	"Type 4 (router ID) and 5 (AS): 4 octets, 4-octet local discriminator, last octet 00. " +
	"Example: 01:aa:bb:cc:00:00:01:00:05:00"

func esCommand() *cli.Command {
	return &cli.Command{
		Name:    "es",
		Aliases: []string{"ethernet-segment"},
		Usage:   "Manage RFC 7432 Ethernet Segments (ESI master table)",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Register an Ethernet Segment",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "esi", Required: true, Usage: esiUsage},
					&cli.BoolFlag{Name: "auto-esi-routes", Usage: "Advertise RT1 and the learned circuit ESI on RT2 for an attached ALL_ACTIVE segment with RD and EVPN auto-advertise. Omit to keep the setting"},
					&cli.BoolFlag{Name: "local-attached", Usage: "This PE attaches to the ES"},
					&cli.StringFlag{Name: "local-pe", Usage: "Local PE IPv6 (required when --local-attached, used for DF judgement)"},
					&cli.StringFlag{Name: "df-election", Usage: "legacy (default for new segments) or rfc7432 (automatic DF per BD). Omit to keep the mode"},
					&cli.StringFlag{Name: "df-pe", Usage: "Initial Designated Forwarder IPv6 in legacy mode. Omit to set later with df-set. With BGP, it stays until an RT4 of another PE for the segment is received (with --rd and EVPN auto-advertise, DF election decides at create, at start and on each RT4); DF election decides from then on, until the next es create or df-set of the segment or a restart"},
					&cli.StringFlag{Name: "mode", Value: "ALL_ACTIVE", Usage: "Redundancy mode: SINGLE_HOMING, ALL_ACTIVE, SINGLE_ACTIVE. SINGLE_ACTIVE is recorded but forwards as ALL_ACTIVE: a non-DF PE stops only BUM and still forwards known unicast"},
					&cli.StringFlag{Name: "rd", Usage: "Route distinguisher for RT4 auto-advertise (with --local-attached; ES-Import RT is derived from the ESI). Empty = no RT4 auto-advertise"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					mode, err := resolveEsiMode(c.String("mode"))
					if err != nil {
						return err
					}
					election, err := parseDFElection(c)
					if err != nil {
						return err
					}
					entry := &v1.EthernetSegment{
						DfElection:     election,
						Esi:            c.String("esi"),
						LocalAttached:  c.Bool("local-attached"),
						LocalPeSrcAddr: c.String("local-pe"),
						DfPeSrcAddr:    c.String("df-pe"),
						RedundancyMode: mode,
						Rd:             c.String("rd"),
					}
					if c.IsSet("auto-esi-routes") {
						caps, err := clients.Es.EsList(context.Background(), connect.NewRequest(&v1.EsListRequest{}))
						if err != nil {
							return err
						}
						if !caps.Msg.SupportsAutoEsiRoutes {
							return fmt.Errorf("upgrade vinberod before setting --auto-esi-routes")
						}
						enabled := c.Bool("auto-esi-routes")
						entry.AutoEsiRoutes = &enabled
					}
					resp, err := clients.Es.EsCreate(context.Background(),
						connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{entry}}))
					if err != nil {
						return err
					}
					for _, es := range resp.Msg.Created {
						if why := es.GetAutoEsiRoutesError(); why != "" {
							fmt.Fprintf(os.Stderr, "Warning [%s]: %s\n", es.GetEsi(), why)
						}
					}
					return printOperationResult(resp.Msg.Created, resp.Msg.Errors, "Ethernet Segment")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete Ethernet Segments by ESI (delete their L2 circuits first: circuits left with the ESI lose the DF filter and the receive split-horizon, and vinberod logs a warning)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "esi", Required: true, Usage: "ESI to delete"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Es.EsDelete(context.Background(),
						connect.NewRequest(&v1.EsDeleteRequest{Esis: []string{c.String("esi")}}))
					if err != nil {
						return err
					}
					for _, esi := range resp.Msg.Deleted {
						fmt.Printf("Deleted ES %s\n", esi)
					}
					return reportItemErrors(resp.Msg.Errors)
				},
			},
			{
				Name:  "list",
				Usage: "List Ethernet Segments",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Es.EsList(context.Background(),
						connect.NewRequest(&v1.EsListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Entries)
					}
					printESList(resp.Msg.Entries)
					return nil
				},
			},
			{
				Name:  "df-set",
				Usage: "Promote a PE to Designated Forwarder for an ES",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "esi", Required: true, Usage: "ESI"},
					&cli.StringFlag{Name: "pe", Required: true, Usage: "DF PE IPv6"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Es.EsSetDf(context.Background(),
						connect.NewRequest(&v1.EsSetDfRequest{Esi: c.String("esi"), DfPeSrcAddr: c.String("pe")}))
					if err != nil {
						return err
					}
					updated := resp.Msg.GetUpdated()
					if updated == nil {
						return fmt.Errorf("server returned no updated entry")
					}
					fmt.Printf("DF set: esi=%s df_pe=%s\n", updated.GetEsi(), updated.GetDfPeSrcAddr())
					return nil
				},
			},
			{
				Name:  "df-clear",
				Usage: "Clear Designated Forwarder for an ES (all attached PEs forward BUM)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "esi", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Es.EsClearDf(context.Background(),
						connect.NewRequest(&v1.EsClearDfRequest{Esi: c.String("esi")}))
					if err != nil {
						return err
					}
					updated := resp.Msg.GetUpdated()
					if updated == nil {
						return fmt.Errorf("server returned no updated entry")
					}
					fmt.Printf("DF cleared: esi=%s\n", updated.GetEsi())
					return nil
				},
			},
		},
	}
}

func resolveEsiMode(s string) (v1.EsiRedundancyMode, error) {
	return resolveProtoEnum[v1.EsiRedundancyMode](s, "ESI_REDUNDANCY_MODE_", v1.EsiRedundancyMode_value)
}

func formatEsiMode(m v1.EsiRedundancyMode) string {
	return formatProtoEnum(m, "ESI_REDUNDANCY_MODE_")
}
