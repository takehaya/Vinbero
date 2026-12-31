package cli

import (
	"context"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
)

func headendV4Command() *cli.Command {
	return &cli.Command{
		Name:    "headend-v4",
		Aliases: []string{"hv4"},
		Usage:   "Manage SRv6 Headend for IPv4",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Create a Headend v4 entry",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "trigger-prefix", Required: true, Usage: "IPv4 CIDR (e.g., 10.0.0.0/24)"},
					&cli.StringFlag{Name: "src-addr", Required: true, Usage: "Outer IPv6 source address"},
					&cli.StringFlag{Name: "segments", Usage: "Segment list (comma-separated); every mode needs one except H_M_GTP4_D_TEID and the plugin slots"},
					&cli.StringFlag{Name: "mode", Value: "H_ENCAPS", Usage: "Headend mode (H_ENCAPS, H_ENCAPS_RED, H_M_GTP4_D, H_M_GTP4_D_TEID, or a headend_v4 plugin slot 16-31)"},
					&cli.UintFlag{Name: "args-offset", Usage: "Args.Mob.Session byte offset in the last SID for H.M.GTP4.D: 1..7, required (0 would overwrite the SID's locator); the other modes do not use it"},
					headendVRFFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					mode, err := resolveMode(c.String("mode"))
					if err != nil {
						return err
					}
					argsOffset, err := uint32Flag(c, "args-offset")
					if err != nil {
						return err
					}
					entry := &v1.Headendv4{
						Mode:          mode,
						TriggerPrefix: c.String("trigger-prefix"),
						SrcAddr:       c.String("src-addr"),
						Segments:      splitSegments(c.String("segments")),
						ArgsOffset:    argsOffset,
						VrfName:       c.String("vrf"),
					}
					resp, err := clients.Hv4.Headendv4Create(context.Background(),
						connect.NewRequest(&v1.Headendv4CreateRequest{Headendv4S: []*v1.Headendv4{entry}}))
					if err != nil {
						return err
					}
					return printOperationResult(resp.Msg.Created, resp.Msg.Errors, "Headend v4")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a Headend v4 entry",
				Flags: []cli.Flag{&cli.StringFlag{Name: "trigger-prefix", Required: true}, headendVRFFlag()},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hv4.Headendv4Delete(context.Background(),
						connect.NewRequest(&v1.Headendv4DeleteRequest{TriggerPrefixes: []string{c.String("trigger-prefix")}, VrfName: c.String("vrf")}))
					if err != nil {
						return err
					}
					if len(resp.Msg.DeletedTriggerPrefixes) > 0 {
						fmt.Printf("Deleted: %s\n", strings.Join(resp.Msg.DeletedTriggerPrefixes, ", "))
					}
					return reportItemErrors(resp.Msg.Errors)
				},
			},
			{
				Name:  "flush",
				Usage: "Delete the Headend v4 entries the API wrote in one VRF (default: the global VRF), or with --all-vrfs in every VRF (requires --yes)",
				Flags: []cli.Flag{
					confirmFlag(),
					headendVRFFlag(),
					headendAllVRFsFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hv4.Headendv4Flush(context.Background(),
						connect.NewRequest(&v1.Headendv4FlushRequest{VrfName: c.String("vrf"), AllVrfs: c.Bool("all-vrfs")}))
					if err != nil {
						return err
					}
					fmt.Printf("Flushed %d Headend v4 entries\n", resp.Msg.DeletedCount)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List the Headend v4 entries of one VRF (default: the global VRF), or with --all-vrfs of every VRF",
				Flags: []cli.Flag{
					headendVRFFlag(),
					headendAllVRFsFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hv4.Headendv4List(context.Background(),
						connect.NewRequest(&v1.Headendv4ListRequest{VrfName: c.String("vrf"), AllVrfs: c.Bool("all-vrfs")}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Headendv4S)
					}
					headers := []string{"TRIGGER PREFIX", "VRF", "MODE", "SRC ADDR", "SEGMENTS"}
					var rows [][]string
					for _, h := range resp.Msg.Headendv4S {
						rows = append(rows, []string{
							h.TriggerPrefix, formatHeadendVRF(h.VrfName, h.VrfId), formatMode(h.Mode), h.SrcAddr, strings.Join(h.Segments, ","),
						})
					}
					printTable(headers, rows)
					return nil
				},
			},
		},
	}
}

func headendV6Command() *cli.Command {
	return &cli.Command{
		Name:    "headend-v6",
		Aliases: []string{"hv6"},
		Usage:   "Manage SRv6 Headend for IPv6",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Create a Headend v6 entry",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "trigger-prefix", Required: true, Usage: "IPv6 CIDR"},
					&cli.StringFlag{Name: "src-addr", Required: true},
					&cli.StringFlag{Name: "segments", Usage: "Segment list (comma-separated); every mode needs one except H_M_GTP6_D_TEID and the plugin slots"},
					&cli.StringFlag{Name: "mode", Value: "H_ENCAPS", Usage: "Headend mode (H_ENCAPS, H_ENCAPS_RED, H_INSERT, H_INSERT_RED, H_M_GTP6_D, H_M_GTP6_D_TEID, or a headend_v6 plugin slot 16-31)"},
					&cli.UintFlag{Name: "args-offset", Usage: "Args.Mob.Session byte offset in the last SID for H.M.GTP6.D: 1..11, required (0 would overwrite the SID's locator); the other modes do not use it"},
					headendVRFFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					mode, err := resolveMode(c.String("mode"))
					if err != nil {
						return err
					}
					argsOffset, err := uint32Flag(c, "args-offset")
					if err != nil {
						return err
					}
					entry := &v1.Headendv6{
						Mode:          mode,
						TriggerPrefix: c.String("trigger-prefix"),
						SrcAddr:       c.String("src-addr"),
						Segments:      splitSegments(c.String("segments")),
						ArgsOffset:    argsOffset,
						VrfName:       c.String("vrf"),
					}
					resp, err := clients.Hv6.Headendv6Create(context.Background(),
						connect.NewRequest(&v1.Headendv6CreateRequest{Headendv6S: []*v1.Headendv6{entry}}))
					if err != nil {
						return err
					}
					return printOperationResult(resp.Msg.Created, resp.Msg.Errors, "Headend v6")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a Headend v6 entry",
				Flags: []cli.Flag{&cli.StringFlag{Name: "trigger-prefix", Required: true}, headendVRFFlag()},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hv6.Headendv6Delete(context.Background(),
						connect.NewRequest(&v1.Headendv6DeleteRequest{TriggerPrefixes: []string{c.String("trigger-prefix")}, VrfName: c.String("vrf")}))
					if err != nil {
						return err
					}
					if len(resp.Msg.DeletedTriggerPrefixes) > 0 {
						fmt.Printf("Deleted: %s\n", strings.Join(resp.Msg.DeletedTriggerPrefixes, ", "))
					}
					return reportItemErrors(resp.Msg.Errors)
				},
			},
			{
				Name:  "flush",
				Usage: "Delete the Headend v6 entries the API wrote in one VRF (default: the global VRF), or with --all-vrfs in every VRF (requires --yes)",
				Flags: []cli.Flag{
					confirmFlag(),
					headendVRFFlag(),
					headendAllVRFsFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hv6.Headendv6Flush(context.Background(),
						connect.NewRequest(&v1.Headendv6FlushRequest{VrfName: c.String("vrf"), AllVrfs: c.Bool("all-vrfs")}))
					if err != nil {
						return err
					}
					fmt.Printf("Flushed %d Headend v6 entries\n", resp.Msg.DeletedCount)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List the Headend v6 entries of one VRF (default: the global VRF), or with --all-vrfs of every VRF",
				Flags: []cli.Flag{
					headendVRFFlag(),
					headendAllVRFsFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hv6.Headendv6List(context.Background(),
						connect.NewRequest(&v1.Headendv6ListRequest{VrfName: c.String("vrf"), AllVrfs: c.Bool("all-vrfs")}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Headendv6S)
					}
					headers := []string{"TRIGGER PREFIX", "VRF", "MODE", "SRC ADDR", "SEGMENTS"}
					var rows [][]string
					for _, h := range resp.Msg.Headendv6S {
						rows = append(rows, []string{
							h.TriggerPrefix, formatHeadendVRF(h.VrfName, h.VrfId), formatMode(h.Mode), h.SrcAddr, strings.Join(h.Segments, ","),
						})
					}
					printTable(headers, rows)
					return nil
				},
			},
		},
	}
}

func headendL2Command() *cli.Command {
	return &cli.Command{
		Name:    "headend-l2",
		Aliases: []string{"hl2"},
		Usage:   "Manage SRv6 Headend for L2 frames",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Create a Headend L2 entry",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "interface", Required: true, Usage: "Customer-facing interface name"},
					&cli.UintFlag{Name: "vlan-id", Required: true, Usage: "VLAN ID (0 for untagged)"},
					&cli.StringFlag{Name: "src-addr", Required: true, Usage: "Outer IPv6 source address"},
					&cli.StringFlag{Name: "segments", Usage: "Segment list (comma-separated); required when --bd-id is 0; in a bridge domain the BD peers have their own"},
					&cli.UintFlag{Name: "bd-id", Usage: "Bridge Domain ID (0 = direct encap)"},
					&cli.StringFlag{Name: "mode", Value: "H_ENCAPS_L2", Usage: "Headend mode (H_ENCAPS_L2, H_ENCAPS_L2_RED)"},
					&cli.StringFlag{Name: "esi", Usage: esiUsage},
					&cli.StringFlag{Name: "df-id", Usage: "Service ID for DF election (1..4294967294), auto to clear, omit to keep"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					mode, err := resolveMode(c.String("mode"))
					if err != nil {
						return err
					}
					vlanID, err := uint32Flag(c, "vlan-id")
					if err != nil {
						return err
					}
					bdID, err := uint32Flag(c, "bd-id")
					if err != nil {
						return err
					}
					id, err := parseDFID(c)
					if err != nil {
						return err
					}
					entry := &v1.HeadendL2{
						DfId:          id,
						InterfaceName: c.String("interface"),
						VlanId:        vlanID,
						SrcAddr:       c.String("src-addr"),
						Segments:      splitSegments(c.String("segments")),
						BdId:          bdID,
						Mode:          mode,
						Esi:           c.String("esi"),
					}
					req := &v1.HeadendL2CreateRequest{HeadendL2S: []*v1.HeadendL2{entry}}
					warnEmptyCreate(len(req.HeadendL2S))
					resp, err := clients.Hl2.HeadendL2Create(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					return printOperationResult(resp.Msg.Created, resp.Msg.Errors, "Headend L2")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a Headend L2 entry",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "interface", Required: true},
					&cli.UintFlag{Name: "vlan-id", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					vlanID, err := uint32Flag(c, "vlan-id")
					if err != nil {
						return err
					}
					target := &v1.HeadendL2DeleteTarget{
						InterfaceName: c.String("interface"),
						VlanId:        vlanID,
					}
					resp, err := clients.Hl2.HeadendL2Delete(context.Background(),
						connect.NewRequest(&v1.HeadendL2DeleteRequest{Targets: []*v1.HeadendL2DeleteTarget{target}}))
					if err != nil {
						return err
					}
					return printOperationResult(resp.Msg.Deleted, resp.Msg.Errors, "Headend L2", "deleted")
				},
			},
			{
				Name:  "flush",
				Usage: "Delete every Headend L2 entry (requires --yes)",
				Flags: []cli.Flag{
					confirmFlag(),
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hl2.HeadendL2Flush(context.Background(),
						connect.NewRequest(&v1.HeadendL2FlushRequest{}))
					if err != nil {
						return err
					}
					fmt.Printf("Flushed %d Headend L2 entries\n", resp.Msg.DeletedCount)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List all Headend L2 entries",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Hl2.HeadendL2List(context.Background(),
						connect.NewRequest(&v1.HeadendL2ListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.HeadendL2S)
					}
					headers := []string{"INTERFACE", "VLAN", "SRC ADDR", "SEGMENTS", "BD_ID", "MODE", "ESI", "DF_ID"}
					var rows [][]string
					for _, h := range resp.Msg.HeadendL2S {
						rows = append(rows, []string{
							h.InterfaceName,
							fmt.Sprintf("%d", h.VlanId),
							h.SrcAddr,
							strings.Join(h.Segments, ","),
							fmt.Sprintf("%d", h.BdId),
							formatMode(h.Mode),
							h.Esi, dfIDString(h.GetDfId()),
						})
					}
					printTable(headers, rows)
					return nil
				},
			},
		},
	}
}

// headendVRFFlag names the VRF a headend command acts on. Omitted, it is the
// global VRF.
func headendVRFFlag() cli.Flag {
	return &cli.StringFlag{Name: "vrf", Usage: "VRF (default: the global VRF); it must already exist"}
}

// headendAllVRFsFlag selects every VRF for list and flush.
func headendAllVRFsFlag() cli.Flag {
	return &cli.BoolFlag{Name: "all-vrfs", Usage: "Every VRF (not with --vrf)"}
}

// formatHeadendVRF renders the VRF column of a headend entry. The VRF
// column comes second so the prefix stays the first field and the segment
// list the last.
func formatHeadendVRF(name string, id uint32) string {
	switch {
	case id == 0:
		return "global"
	case name == "":
		return fmt.Sprintf("vrf_id=%d", id)
	default:
		return name
	}
}

// splitSegments splits a comma-separated segment list; an omitted or empty
// one is no segments, which the server takes or refuses by the mode. An
// empty element of a longer list is kept, and the server refuses it
// wherever it sends with the segments (not for a circuit in a bridge
// domain, which sends with its BD peers').
func splitSegments(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
