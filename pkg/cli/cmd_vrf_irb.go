package cli

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
)

func vrfIrbAttachCommand() *cli.Command {
	return &cli.Command{
		Name:  "irb-attach",
		Usage: "Attach EVPN IRB to a VRF's bridge facet (Anycast Gateway SVI)",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "vrf", Required: true, Usage: "EVI VRF name carrying the bridge facet"},
			&cli.StringFlag{Name: "l3-vrf", Usage: "Target L3 VRF name (defaults to --vrf when omitted)"},
			&cli.StringFlag{Name: "anycast-mac", Required: true, Usage: "Anycast Gateway MAC (48-bit unicast)"},
			&cli.StringFlag{Name: "anycast-ipv4", Usage: "Anycast Gateway IPv4 CIDR (e.g. 10.10.0.1/24)"},
			&cli.StringFlag{Name: "anycast-ipv6", Usage: "Anycast Gateway IPv6 CIDR (e.g. 2001:db8:10::1/64)"},
			&cli.StringFlag{Name: "mode", Usage: "IRB forwarding mode: symmetric (default) or asymmetric"},
			&cli.BoolFlag{Name: "arp-nd-suppression", Usage: "Populate SVI NUD_PERMANENT neighbors from remote RT2 MAC+IP (always effective in asymmetric mode)"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.Vrf.VrfIrbAttach(context.Background(),
				connect.NewRequest(&v1.VrfIrbAttachRequest{
					VrfName: c.String("vrf"),
					Irb: &v1.VrfIrb{
						L3Vrf:            c.String("l3-vrf"),
						AnycastMac:       c.String("anycast-mac"),
						AnycastIpv4:      c.String("anycast-ipv4"),
						AnycastIpv6:      c.String("anycast-ipv6"),
						Mode:             c.String("mode"),
						ArpNdSuppression: c.Bool("arp-nd-suppression"),
					},
				}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.GetVrf())
			}
			v := resp.Msg.GetVrf()
			irb := v.GetIrb()
			mode := irb.GetMode()
			if mode == "" {
				mode = "symmetric"
			}
			fmt.Printf("vrf %s: irb attached (l3_vrf=%s mode=%s arp_nd_suppression=%v anycast_mac=%s)\n",
				v.GetName(), irb.GetL3Vrf(), mode, irb.GetArpNdSuppression(), irb.GetAnycastMac())
			return nil
		},
	}
}

func vrfIrbDetachCommand() *cli.Command {
	return &cli.Command{
		Name:  "irb-detach",
		Usage: "Detach Symmetric EVPN IRB from a VRF's bridge facet",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "vrf", Required: true, Usage: "EVI VRF name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			_, err := clients.Vrf.VrfIrbDetach(context.Background(),
				connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: c.String("vrf")}))
			if err != nil {
				return err
			}
			fmt.Println("detached")
			return nil
		},
	}
}

func vrfIrbListCommand() *cli.Command {
	return &cli.Command{
		Name:  "irb-list",
		Usage: "List attached EVPN IRB gateways",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.Vrf.VrfIrbList(context.Background(),
				connect.NewRequest(&v1.VrfIrbListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.GetIrbs())
			}
			headers := []string{"VRF", "BRIDGE", "BD_ID", "L3_VRF", "L3_VRF_ID", "MODE", "ARP_ND_SUPP", "ANYCAST_MAC", "ANYCAST_IPV4", "ANYCAST_IPV6"}
			var rows [][]string
			for _, e := range resp.Msg.GetIrbs() {
				irb := e.GetIrb()
				v4 := irb.GetAnycastIpv4()
				if v4 == "" {
					v4 = "-"
				}
				v6 := irb.GetAnycastIpv6()
				if v6 == "" {
					v6 = "-"
				}
				mode := irb.GetMode()
				if mode == "" {
					mode = "symmetric"
				}
				rows = append(rows, []string{
					e.GetVrfName(),
					e.GetBridgeName(),
					fmt.Sprintf("%d", e.GetBdId()),
					irb.GetL3Vrf(),
					fmt.Sprintf("%d", e.GetL3VrfId()),
					mode,
					fmt.Sprintf("%v", irb.GetArpNdSuppression()),
					irb.GetAnycastMac(),
					v4,
					v6,
				})
			}
			printTable(headers, rows)
			return nil
		},
	}
}
