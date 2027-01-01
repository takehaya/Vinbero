package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
)

// splitMembers parses a comma-separated interface list, trimming whitespace
// and dropping empty elements: "eth1, eth2," must not yield " eth2" (which
// fails netlink name resolution) or a trailing empty member.
func splitMembers(s string) []string {
	var out []string
	for _, m := range strings.Split(s, ",") {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}
	return out
}

// vrfCommand is the single VRF operator surface, covering both facets of the
// VRF object: the kernel device (create/delete) and the ingress facet
// (ac-add/ac-remove/policy). show renders both.
func vrfCommand() *cli.Command {
	return &cli.Command{
		Name:  "vrf",
		Usage: "Manage VRFs (kernel device + ingress access-circuit membership)",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Create (or adopt) a kernel VRF device; allocates the VRF's vrf_id",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "VRF name"},
					&cli.UintFlag{Name: "table-id", Required: true, Usage: "Routing table ID (not 253, 254 or 255, which the kernel reserves)"},
					&cli.StringFlag{Name: "members", Usage: "Member interfaces (comma-separated)"},
					&cli.BoolFlag{Name: "enable-l3mdev-rule", Usage: "Add the l3mdev ip rule if it is missing (the default while the VRF has ACs); =false opts out"},
					&cli.BoolFlag{Name: "no-unreachable-default", Usage: "Do not add the unreachable default routes to the table (a miss then goes on to the main table)"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					members := splitMembers(c.String("members"))
					tableID, err := uint32Flag(c, "table-id")
					if err != nil {
						return err
					}
					resp, err := clients.Vrf.VrfCreate(context.Background(),
						connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{
							Name:                 c.String("name"),
							TableId:              tableID,
							Members:              members,
							EnableL3MdevRule:     l3mdevRuleFlag(c),
							NoUnreachableDefault: c.Bool("no-unreachable-default"),
						}}}))
					if err != nil {
						return err
					}
					for _, v := range resp.Msg.Created {
						fmt.Printf("vrf %s created (vrf_id=%d table_id=%d ifindex=%d)\n",
							v.GetName(), v.GetVrfId(), v.GetTableId(), v.GetIfindex())
						printDroppedMembers(v)
					}
					// The per-VRF lines above are the success output; hand
					// printOperationResult only the errors so it does not
					// print a redundant count line.
					return printOperationResult([]*v1.Vrf(nil), resp.Msg.Errors, "VRF")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a VRF (device + identity); refused while a SID, AC, vrf-bgp binding, bridge or headend entry references it",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Vrf.VrfDelete(context.Background(),
						connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{c.String("name")}}))
					if err != nil {
						return err
					}
					if len(resp.Msg.DeletedNames) > 0 {
						fmt.Printf("Deleted: %s\n", strings.Join(resp.Msg.DeletedNames, ", "))
					}
					// Same single-success-line convention as create above.
					return printOperationResult([]string(nil), resp.Msg.Errors, "VRF", "deleted")
				},
			},
			{
				Name:  "bridge-attach",
				Usage: "Attach the L2 bridge-domain facet: create (or adopt) the kernel bridge on a VRF",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true, Usage: "VRF name"},
					&cli.StringFlag{Name: "name", Required: true, Usage: "Bridge device name"},
					&cli.UintFlag{Name: "bd-id", Required: true, Usage: "Bridge Domain ID (1..65535)"},
					&cli.StringFlag{Name: "members", Usage: "Member interfaces (comma-separated)"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					bdID, err := uint32Flag(c, "bd-id")
					if err != nil {
						return err
					}
					resp, err := clients.Vrf.VrfBridgeAttach(context.Background(),
						connect.NewRequest(&v1.VrfBridgeAttachRequest{
							VrfName: c.String("vrf"),
							Bridge: &v1.Bridge{
								Name:    c.String("name"),
								BdId:    bdID,
								Members: splitMembers(c.String("members")),
							},
						}))
					if err != nil {
						return err
					}
					b := resp.Msg.GetVrf().GetBridge()
					fmt.Printf("vrf %s: bridge %s attached (bd_id=%d ifindex=%d)\n",
						resp.Msg.GetVrf().GetName(), b.GetName(), b.GetBdId(), b.GetIfindex())
					printDroppedMembers(resp.Msg.GetVrf())
					return nil
				},
			},
			{
				Name:  "bridge-detach",
				Usage: "Detach the L2 facet: delete the kernel bridge (refused while a SID references it)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true, Usage: "VRF name"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					_, err := clients.Vrf.VrfBridgeDetach(context.Background(),
						connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: c.String("vrf")}))
					if err != nil {
						return err
					}
					fmt.Println("detached")
					return nil
				},
			},
			{
				Name:  "bridge-member-add",
				Usage: "Enslave one more interface to the VRF's attached bridge (kept across daemon restarts)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true, Usage: "VRF name"},
					&cli.StringFlag{Name: "interface", Required: true, Usage: "Interface to enslave"},
				},
				Action: func(c *cli.Context) error {
					resp, err := clientsFromContext(c).Vrf.VrfBridgeMemberAdd(context.Background(),
						connect.NewRequest(&v1.VrfBridgeMemberAddRequest{
							VrfName: c.String("vrf"), InterfaceName: c.String("interface"),
						}))
					if err != nil {
						return err
					}
					b := resp.Msg.GetVrf().GetBridge()
					fmt.Printf("vrf %s: %s added to bridge %s (members: %s)\n",
						resp.Msg.GetVrf().GetName(), c.String("interface"), b.GetName(), strings.Join(b.GetMembers(), ","))
					return nil
				},
			},
			{
				Name:  "bridge-member-remove",
				Usage: "Release an interface from the VRF's attached bridge (members declared in the config file are refused; remove them there)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true, Usage: "VRF name"},
					&cli.StringFlag{Name: "interface", Required: true, Usage: "Interface to release"},
				},
				Action: func(c *cli.Context) error {
					resp, err := clientsFromContext(c).Vrf.VrfBridgeMemberRemove(context.Background(),
						connect.NewRequest(&v1.VrfBridgeMemberRemoveRequest{
							VrfName: c.String("vrf"), InterfaceName: c.String("interface"),
						}))
					if err != nil {
						return err
					}
					fmt.Printf("vrf %s: %s removed from bridge %s\n",
						resp.Msg.GetVrf().GetName(), c.String("interface"), resp.Msg.GetVrf().GetBridge().GetName())
					return nil
				},
			},
			vrfIrbAttachCommand(),
			vrfIrbDetachCommand(),
			vrfIrbListCommand(),
			{
				Name:  "ac-add",
				Usage: "Add an ingress access circuit {interface, vlan} to a VRF (creates the VRF)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true, Usage: "VRF name (reserved name \"global\" maps the AC to the underlay, vrf_id 0)"},
					&cli.StringFlag{Name: "interface", Required: true, Usage: "Ingress interface name"},
					&cli.UintFlag{Name: "vlan", Usage: "VLAN ID (0 = untagged)"},
					&cli.BoolFlag{Name: "remove-with-interface", Usage: "Remove the AC once its interface is gone, instead of keeping it until ac-remove"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					vlan, err := uint32Flag(c, "vlan")
					if err != nil {
						return err
					}
					resp, err := clients.Vrf.VrfAcAdd(context.Background(),
						connect.NewRequest(&v1.VrfAcAddRequest{
							Name: c.String("vrf"),
							Ac: &v1.VrfAc{
								InterfaceName: c.String("interface"), Vlan: vlan,
								RemoveWithInterface: c.Bool("remove-with-interface"),
							},
						}))
					if err != nil {
						return err
					}
					v := resp.Msg.GetVrf()
					fmt.Printf("vrf %s (vrf_id=%d): %d access circuit(s)\n", v.GetName(), v.GetVrfId(), len(v.GetAcs()))
					return nil
				},
			},
			{
				Name:  "ac-remove",
				Usage: "Remove an ingress access circuit from a VRF",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true, Usage: "VRF name"},
					&cli.StringFlag{Name: "interface", Required: true, Usage: "Ingress interface name"},
					&cli.UintFlag{Name: "vlan", Usage: "VLAN ID (0 = untagged)"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					vlan, err := uint32Flag(c, "vlan")
					if err != nil {
						return err
					}
					_, err = clients.Vrf.VrfAcRemove(context.Background(),
						connect.NewRequest(&v1.VrfAcRemoveRequest{
							Name: c.String("vrf"),
							Ac:   &v1.VrfAc{InterfaceName: c.String("interface"), Vlan: vlan},
						}))
					if err != nil {
						return err
					}
					fmt.Println("removed")
					return nil
				},
			},
			{
				Name:  "policy",
				Usage: "Set the global ingress policy (default-deny); without --default-deny, default-deny stays as it is",
				Flags: []cli.Flag{
					&cli.BoolFlag{Name: "default-deny", DefaultText: "the current setting", Usage: "Apply --deny-action to unmapped ACs instead of letting them fall into the global VRF (vrf 0); --default-deny=false turns it off"},
					&cli.StringFlag{Name: "deny-action", Value: "drop", Usage: "Action for unmapped ACs under default-deny: drop | pass"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					defaultDeny, err := defaultDenyFlag(c, clients)
					if err != nil {
						return err
					}
					resp, err := clients.Vrf.VrfSetPolicy(context.Background(),
						connect.NewRequest(&v1.VrfSetPolicyRequest{
							Policy: &v1.VrfPolicy{
								DefaultDeny: &defaultDeny,
								DenyAction:  c.String("deny-action"),
							},
						}))
					if err != nil {
						return err
					}
					p := resp.Msg.GetPolicy()
					fmt.Printf("ingress policy: default_deny=%t deny_action=%s\n", p.GetDefaultDeny(), p.GetDenyAction())
					return nil
				},
			},
			{
				Name:  "show",
				Usage: "Show VRFs (kernel device + bridge + ingress facets) and the global policy",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Vrf.VrfShow(context.Background(),
						connect.NewRequest(&v1.VrfShowRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg)
					}
					if p := resp.Msg.GetPolicy(); p != nil {
						fmt.Printf("policy: default_deny=%t deny_action=%s\n", p.GetDefaultDeny(), p.GetDenyAction())
					}
					headers := []string{"VRF", "VRF_ID", "TABLE_ID", "IFINDEX", "BD_ID", "BRIDGE", "IRB_VRF", "IRB_MAC", "INTERFACE", "VLAN"}
					var rows [][]string
					for _, v := range resp.Msg.Vrfs {
						// Facet columns repeat per AC row; "-" = the facet is absent.
						tableID, ifindex := "-", "-"
						if v.GetIfindex() != 0 {
							tableID = fmt.Sprintf("%d", v.GetTableId())
							ifindex = fmt.Sprintf("%d", v.GetIfindex())
						}
						bdID, bridge := "-", "-"
						if b := v.GetBridge(); b != nil {
							bdID = fmt.Sprintf("%d", b.GetBdId())
							bridge = b.GetName()
						}
						irbVrf, irbMac := "-", "-"
						if irb := v.GetIrb(); irb != nil {
							irbVrf = irb.GetL3Vrf()
							irbMac = irb.GetAnycastMac()
						}
						if len(v.Acs) == 0 {
							rows = append(rows, []string{v.Name, fmt.Sprintf("%d", v.VrfId), tableID, ifindex, bdID, bridge, irbVrf, irbMac, "-", "-"})
							continue
						}
						for _, ac := range v.Acs {
							rows = append(rows, []string{
								v.Name, fmt.Sprintf("%d", v.VrfId), tableID, ifindex, bdID, bridge, irbVrf, irbMac,
								ac.InterfaceName, fmt.Sprintf("%d", ac.Vlan),
							})
						}
					}
					printTable(headers, rows)
					for _, v := range resp.Msg.Vrfs {
						if c := v.GetTableHeldOpen(); c != "" {
							fmt.Printf("vrf %s: table %d is open, without the unreachable default, for the %s; "+
								"delete the circuit and restart to close it, or opt the VRFs on the table out to keep it open\n", v.GetName(), v.GetTableId(), c)
						}
						if m := v.GetMembersWithoutAc(); len(m) > 0 {
							fmt.Printf("vrf %s: member ports without an AC, whose encapsulation the VRF table drops: %s\n",
								v.GetName(), strings.Join(m, ", "))
						}
						printDroppedMembers(v)
					}
					return nil
				},
			},
		},
	}
}

// printDroppedMembers prints the ports that are no members of the VRF's device
// or bridge any more because they belong elsewhere.
func printDroppedMembers(v *v1.Vrf) {
	for _, d := range v.GetDroppedMembers() {
		fmt.Printf("vrf %s: vinberod dropped %s from the members of %s: %s. If it belongs there, rejoin it by command now or check that the config lists it for the next start.\n",
			v.GetName(), d.GetInterfaceName(), d.GetDevice(), d.GetReason())
	}
}

// defaultDenyFlag is --default-deny when it is given and the daemon's current
// setting when it is not: VrfSetPolicy replaces the whole policy, so a flag
// left out must not be sent as false. With no flag at all there is nothing to
// set, and the command is refused.
func defaultDenyFlag(c *cli.Context, clients *Clients) (bool, error) {
	if c.IsSet("default-deny") {
		return c.Bool("default-deny"), nil
	}
	if !c.IsSet("deny-action") {
		return false, errors.New("nothing to set: give --default-deny, --default-deny=false or --deny-action")
	}
	resp, err := clients.Vrf.VrfShow(c.Context, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: true}))
	if err != nil {
		return false, fmt.Errorf("read the current policy: %w", err)
	}
	if resp.Msg.GetPolicy() == nil {
		return false, errors.New("the daemon did not report its current policy: give --default-deny or --default-deny=false")
	}
	return resp.Msg.GetPolicy().GetDefaultDeny(), nil
}

// l3mdevRuleFlag is --enable-l3mdev-rule when it is given, and nil (the
// default: on while the VRF has ACs) when it is not.
func l3mdevRuleFlag(c *cli.Context) *bool {
	if !c.IsSet("enable-l3mdev-rule") {
		return nil
	}
	on := c.Bool("enable-l3mdev-rule")
	return &on
}
