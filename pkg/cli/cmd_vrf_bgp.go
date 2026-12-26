package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"github.com/urfave/cli/v2"
	"gopkg.in/yaml.v3"
)

func vrfBgpCommand() *cli.Command {
	return &cli.Command{
		Name:    "vrf-bgp",
		Aliases: []string{"vbgp"},
		Usage:   "Manage VRF <-> BGP route-target bindings",
		Subcommands: []*cli.Command{
			vrfBgpBindCommand(),
			vrfBgpUnbindCommand(),
			vrfBgpListCommand(),
			vrfBgpUpdateCommand(),
			vrfBgpRTCommand(),
			vrfBgpFamilyCommand(),
		},
	}
}

// vrfBgpBindFlags is the flag set bind and update share: they take the same
// inputs. A bind replaces the whole binding; update changes what its flags
// name (preservePriorBindingFields, patchRouteTargets).
func vrfBgpBindFlags(requireVRF bool) []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "vrf", Required: requireVRF, Usage: "VRF device name"},
		&cli.StringFlag{Name: "import-rts", Usage: "Import route targets of vpnv4 and vpnv6 (comma-separated, legacy L3VPN shorthand; not with --rt)"},
		&cli.StringFlag{Name: "export-rts", Usage: "Export route targets of vpnv4 and vpnv6 (comma-separated, legacy L3VPN shorthand; not with --rt)"},
		&cli.StringSliceFlag{Name: "rt", Usage: "Repeatable: FAMILY:RT[:DIRECTION] (e.g. vpnv4:65000:200:both, mup_ipv4:100:6000:import)"},
		&cli.StringFlag{Name: "default-locator", Usage: "Locator name for this VRF's local SIDs"},
		&cli.StringFlag{Name: "rd", Usage: "Route distinguisher for auto-advertised local prefixes (e.g. 65100:200)"},
		&cli.StringFlag{Name: "redistribute", Usage: "Auto-advertise protocols (comma-separated: connected,static)"},
		&cli.UintFlag{Name: "max-prefixes", Usage: "Cap on auto-advertised prefixes for this VRF (0 = unlimited)"},
		&cli.StringFlag{Name: "mup-gtp4-source-prefix", Usage: "RFC 9433 6.6 GTP4 downlink source-embed prefix for this VRF's RD (IPv6, /96 or shorter; empty = off, requires --rd)"},
		&cli.StringFlag{Name: "endpoint-behavior", Usage: "SRv6 endpoint behavior auto-advertise signals for this VRF, decimal or 0x-prefixed: 0 = built-in End.DT4/End.DT6, 0x8000-0xFFFE = a codepoint a control-plane plugin claims (advertised with that plugin's decap SID for this VRF)"},
		&cli.BoolFlag{Name: "evpn-rt5", Usage: "Auto-advertise VRF-local prefixes as EVPN RT5 (IP Prefix)"},
		&cli.BoolFlag{Name: "evpn-rt5-dt46", Usage: "Use a single End.DT46 SID for EVPN RT5 IPv4+IPv6 prefixes"},
		&cli.StringFlag{Name: "evpn-rt5-router-mac", Usage: "Optional Router's MAC extended community for EVPN RT5 advertisements (aa:bb:cc:dd:ee:ff)"},
	}
}

// buildBindingFromFlags assembles a VrfBgpBinding from the bind/update flags
// shared via vrfBgpBindFlags. --rt entries are merged into families; legacy
// --import-rts / --export-rts are passed through unchanged so the server's
// Normalize step expands them. The two forms are refused together, as in the
// config file: the families would win and the legacy lists would be lost.
func buildBindingFromFlags(c *cli.Context) (*v1.VrfBgpBinding, error) {
	if c.IsSet("rt") && (c.IsSet("import-rts") || c.IsSet("export-rts")) {
		return nil, errors.New("--rt and --import-rts / --export-rts cannot be used together: " +
			"write the vpnv4 and vpnv6 route targets as --rt vpnv4:RT:import, --rt vpnv6:RT:export and so on")
	}
	maxPfx, err := uint32Flag(c, "max-prefixes")
	if err != nil {
		return nil, err
	}
	families, err := parseRTFlags(c.StringSlice("rt"))
	if err != nil {
		return nil, err
	}
	behavior, err := endpointBehaviorFlag(c.String("endpoint-behavior"))
	if err != nil {
		return nil, err
	}
	var evpnRT5 *v1.EvpnRt5Config
	if c.Bool("evpn-rt5") || c.Bool("evpn-rt5-dt46") || c.String("evpn-rt5-router-mac") != "" {
		evpnRT5 = &v1.EvpnRt5Config{
			Enabled:   c.Bool("evpn-rt5"),
			UseDt46:   c.Bool("evpn-rt5-dt46"),
			RouterMac: c.String("evpn-rt5-router-mac"),
		}
	}
	return &v1.VrfBgpBinding{
		VrfName:             c.String("vrf"),
		ImportRts:           csvFlag(c.String("import-rts")),
		ExportRts:           csvFlag(c.String("export-rts")),
		DefaultLocator:      c.String("default-locator"),
		Rd:                  c.String("rd"),
		Redistribute:        csvFlag(c.String("redistribute")),
		MaxPrefixes:         maxPfx,
		Families:            families,
		MupGtp4SourcePrefix: c.String("mup-gtp4-source-prefix"),
		EndpointBehavior:    behavior,
		EvpnRt5:             evpnRT5,
	}, nil
}

// endpointBehaviorFlag parses --endpoint-behavior the way the plugin
// commands parse a claimed behavior: decimal or 0x-prefixed. Empty is 0, the
// built-in behavior. The range is checked here with the server's parser, so
// a codepoint the server would refuse never reaches it.
func endpointBehaviorFlag(value string) (uint32, error) {
	if strings.TrimSpace(value) == "" {
		return 0, nil
	}
	parsed, err := parseBehaviorFlags([]string{value})
	if err != nil {
		return 0, fmt.Errorf("--endpoint-behavior: %w", err)
	}
	behavior, err := vrfbgp.ParseEndpointBehavior(parsed[0])
	if err != nil {
		return 0, fmt.Errorf("--endpoint-behavior: %w", err)
	}
	return uint32(behavior), nil
}

func vrfBgpBindCommand() *cli.Command {
	return &cli.Command{
		Name:        "bind",
		Usage:       "Bind a VRF to its BGP route-target policy (replaces the VRF's binding; use update to change part of it)",
		Description: vpnImportRemovalNote,
		Flags:       vrfBgpBindFlags(true),
		Action: func(c *cli.Context) error {
			b, err := buildBindingFromFlags(c)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.VrfBgp.VrfBgpBind(context.Background(),
				connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{b}}))
			if err != nil {
				return err
			}
			return printOperationResult(resp.Msg.Bound, resp.Msg.Errors, "VrfBgpBinding", "bound")
		},
	}
}

// vpnImportRemovalNote is the help text of every command that can take a
// vpnv4 / vpnv6 import away, a binding replaced by bind or update included.
const vpnImportRemovalNote = "Received vpnv4 / vpnv6 routes are evaluated again after the change:\n" +
	"routes no VRF imports any more are removed from the data plane.\n" +
	"When no binding declares an RT under the family any more, the family is\n" +
	"default-allow again and every received route of it is installed."

func vrfBgpUnbindCommand() *cli.Command {
	return &cli.Command{
		Name:        "unbind",
		Usage:       "Remove a VRF's BGP binding",
		Description: vpnImportRemovalNote,
		Flags:       []cli.Flag{&cli.StringFlag{Name: "vrf", Required: true}},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.VrfBgp.VrfBgpUnbind(context.Background(),
				connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{c.String("vrf")}}))
			if err != nil {
				return err
			}
			for _, e := range resp.Msg.Errors {
				fmt.Fprintf(os.Stderr, "error: %s: %s\n", e.TriggerPrefix, e.Reason)
			}
			if len(resp.Msg.UnboundVrfNames) > 0 {
				fmt.Printf("Unbound: %s\n", strings.Join(resp.Msg.UnboundVrfNames, ", "))
			}
			if len(resp.Msg.Errors) > 0 {
				return fmt.Errorf("%d unbind operation(s) failed", len(resp.Msg.Errors))
			}
			return nil
		},
	}
}

func vrfBgpListCommand() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List VRF BGP bindings",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.VrfBgp.VrfBgpList(context.Background(),
				connect.NewRequest(&v1.VrfBgpListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Bindings)
			}
			headers := []string{"VRF", "RD", "FAMILIES", "REDISTRIBUTE", "MAX_PFX", "DEFAULT_LOCATOR", "ENDPOINT_BEHAVIOR"}
			var rows [][]string
			for _, b := range resp.Msg.Bindings {
				rows = append(rows, []string{
					b.VrfName,
					b.Rd,
					renderFamilies(b.GetFamilies()),
					strings.Join(b.Redistribute, ","),
					fmt.Sprintf("%d", b.MaxPrefixes),
					b.DefaultLocator,
					renderEndpointBehavior(b.GetEndpointBehavior()),
				})
			}
			printTable(headers, rows)
			printPendingFamilies(resp.Msg.Bindings)
			return nil
		},
	}
}

func vrfBgpUpdateCommand() *cli.Command {
	return &cli.Command{
		Name:        "update",
		Usage:       "Change a VRF binding (omitted flags preserve prior values; a route-target flag replaces only the families and directions it names)",
		Description: vpnImportRemovalNote,
		Flags:       vrfBgpBindFlags(true),
		Action: func(c *cli.Context) error {
			b, err := buildBindingFromFlags(c)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			// UpdateBinding is full-replace at the proto level, but proto3
			// scalars cannot distinguish "set to zero" from "not provided",
			// so a CLI user who omits --rd on a binding would silently clear
			// it. Fetch prev and fill every flag the user did NOT explicitly
			// set from prev, so the CLI's semantic is "patch what I passed".
			if err := preservePriorBindingFields(c, b, clients); err != nil {
				return err
			}
			resp, err := clients.VrfBgp.UpdateBinding(context.Background(),
				connect.NewRequest(&v1.UpdateBindingRequest{Binding: b}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.GetBinding())
			}
			fmt.Printf("Updated: %s\n", resp.Msg.GetBinding().GetVrfName())
			return nil
		},
	}
}

// preservePriorBindingFields reads the binding currently stored under
// b.VrfName and copies, for every flag the caller did NOT pass, the prior
// value into b. The list of "patchable" fields matches vrfBgpBindFlags so
// every scalar zero a user did not type is restored. Route targets are
// restored per family and direction, see patchRouteTargets.
func preservePriorBindingFields(c *cli.Context, b *v1.VrfBgpBinding, clients *Clients) error {
	listResp, err := clients.VrfBgp.VrfBgpList(c.Context, connect.NewRequest(&v1.VrfBgpListRequest{}))
	if err != nil {
		return fmt.Errorf("fetch prior binding state: %w", err)
	}
	var prev *v1.VrfBgpBinding
	for _, p := range listResp.Msg.GetBindings() {
		if p.GetVrfName() == b.GetVrfName() {
			prev = p
			break
		}
	}
	if prev == nil {
		// No prior binding: nothing to preserve. The server returns NotFound
		// in this case anyway (UpdateBinding requires existing).
		return nil
	}
	if !c.IsSet("rd") {
		b.Rd = prev.GetRd()
	}
	if !c.IsSet("default-locator") {
		b.DefaultLocator = prev.GetDefaultLocator()
	}
	if !c.IsSet("redistribute") {
		b.Redistribute = prev.GetRedistribute()
	}
	if !c.IsSet("max-prefixes") {
		b.MaxPrefixes = prev.GetMaxPrefixes()
	}
	if !c.IsSet("mup-gtp4-source-prefix") {
		// Explicit clear stays possible: --mup-gtp4-source-prefix "" is IsSet.
		b.MupGtp4SourcePrefix = prev.GetMupGtp4SourcePrefix()
	}
	if !c.IsSet("endpoint-behavior") {
		// Explicit return to the built-in behavior stays possible:
		// --endpoint-behavior 0 is IsSet.
		b.EndpointBehavior = prev.GetEndpointBehavior()
	}
	preservePriorEvpnRt5(c, b, prev)
	return patchRouteTargets(c, b, prev)
}

func preservePriorEvpnRt5(c *cli.Context, b, prev *v1.VrfBgpBinding) {
	if !c.IsSet("evpn-rt5") && !c.IsSet("evpn-rt5-dt46") && !c.IsSet("evpn-rt5-router-mac") {
		b.EvpnRt5 = prev.GetEvpnRt5()
		return
	}
	prevRT5 := prev.GetEvpnRt5()
	if prevRT5 == nil {
		return
	}
	if b.EvpnRt5 == nil {
		b.EvpnRt5 = &v1.EvpnRt5Config{}
	}
	if !c.IsSet("evpn-rt5") {
		b.EvpnRt5.Enabled = prevRT5.GetEnabled()
	}
	if !c.IsSet("evpn-rt5-dt46") {
		b.EvpnRt5.UseDt46 = prevRT5.GetUseDt46()
	}
	if !c.IsSet("evpn-rt5-router-mac") {
		b.EvpnRt5.RouterMac = prevRT5.GetRouterMac()
	}
}

// patchRouteTargets puts prev's route targets into b, except those of the
// families and directions the caller's flags name: --import-rts is the import
// direction of the families its shorthand stands for, --export-rts the export
// direction, and an --rt entry its own family and direction (both without
// one). An empty --import-rts or --export-rts clears what it names. The
// result goes out as families only, so the server has no legacy lists to
// reconcile with them.
func patchRouteTargets(c *cli.Context, b, prev *v1.VrfBgpBinding) error {
	if !c.IsSet("rt") && !c.IsSet("import-rts") && !c.IsSet("export-rts") {
		b.Families = prev.GetFamilies()
		b.ImportRts = prev.GetImportRts()
		b.ExportRts = prev.GetExportRts()
		return nil
	}
	named := map[string]vrfbgp.Direction{}
	given := map[string][]*v1.VrfBgpRouteTarget{}
	for fam, policy := range b.GetFamilies() {
		for _, rt := range policy.GetRouteTargets() {
			dir, err := vrfbgp.ParseDirection(rt.GetDirection())
			if err != nil {
				return err
			}
			named[fam] |= dir
			given[fam] = append(given[fam], rt)
		}
	}
	for _, legacy := range []struct {
		flag string
		dir  vrfbgp.Direction
		rts  []string
	}{
		{"import-rts", vrfbgp.DirectionImport, b.GetImportRts()},
		{"export-rts", vrfbgp.DirectionExport, b.GetExportRts()},
	} {
		if !c.IsSet(legacy.flag) {
			continue
		}
		for _, family := range vrfbgp.LegacyFamilies() {
			fam := string(family)
			named[fam] |= legacy.dir
			for _, rt := range legacy.rts {
				given[fam] = append(given[fam], &v1.VrfBgpRouteTarget{Rt: rt, Direction: legacy.dir.String()})
			}
		}
	}

	families := make(map[string]*v1.VrfBgpFamily, len(prev.GetFamilies())+len(given))
	for fam, policy := range prev.GetFamilies() {
		kept, err := routeTargetsWithout(policy.GetRouteTargets(), named[fam])
		if err != nil {
			return fmt.Errorf("stored family %q: %w", fam, err)
		}
		families[fam] = &v1.VrfBgpFamily{RouteTargets: kept}
	}
	for fam, rts := range given {
		if families[fam] == nil {
			families[fam] = &v1.VrfBgpFamily{}
		}
		families[fam].RouteTargets = append(families[fam].RouteTargets, rts...)
	}
	b.Families, b.ImportRts, b.ExportRts = families, nil, nil
	return nil
}

// routeTargetsWithout returns rts with the direction bits in dir taken away,
// leaving out those with no direction left.
func routeTargetsWithout(rts []*v1.VrfBgpRouteTarget, dir vrfbgp.Direction) ([]*v1.VrfBgpRouteTarget, error) {
	var kept []*v1.VrfBgpRouteTarget
	for _, rt := range rts {
		has, err := vrfbgp.ParseDirection(rt.GetDirection())
		if err != nil {
			return nil, err
		}
		if left := has &^ dir; left != 0 {
			kept = append(kept, &v1.VrfBgpRouteTarget{Rt: rt.GetRt(), Direction: left.String()})
		}
	}
	return kept, nil
}

func vrfBgpRTCommand() *cli.Command {
	return &cli.Command{
		Name:  "rt",
		Usage: "Manage route targets on a VRF binding",
		Subcommands: []*cli.Command{
			{
				Name:  "add",
				Usage: "Add (or extend the direction bitmask of) one RT under one family",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true},
					&cli.StringFlag{Name: "family", Required: true, Usage: "vpnv4 / vpnv6 / evpn / mup_ipv4 / mup_ipv6"},
					&cli.StringFlag{Name: "rt", Required: true, Usage: "Route target (e.g. 65000:200, 10.0.0.1:200)"},
					&cli.StringFlag{Name: "direction", Value: "both", Usage: "import / export / both"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.VrfBgp.AddRouteTarget(context.Background(),
						connect.NewRequest(&v1.AddRouteTargetRequest{
							VrfName: c.String("vrf"),
							Family:  c.String("family"),
							RouteTarget: &v1.VrfBgpRouteTarget{
								Rt:        c.String("rt"),
								Direction: c.String("direction"),
							},
						}))
					if err != nil {
						return err
					}
					return printBindingResult(c, resp.Msg.GetBinding(), "Added")
				},
			},
			{
				Name:        "remove",
				Usage:       "Remove one RT (or one direction bit of it) from a family",
				Description: vpnImportRemovalNote,
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true},
					&cli.StringFlag{Name: "family", Required: true},
					&cli.StringFlag{Name: "rt", Required: true},
					&cli.StringFlag{Name: "direction", Usage: "Empty strips the whole RT; import/export strips only that bit"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.VrfBgp.RemoveRouteTarget(context.Background(),
						connect.NewRequest(&v1.RemoveRouteTargetRequest{
							VrfName:   c.String("vrf"),
							Family:    c.String("family"),
							Rt:        c.String("rt"),
							Direction: c.String("direction"),
						}))
					if err != nil {
						return err
					}
					return printBindingResult(c, resp.Msg.GetBinding(), "Removed")
				},
			},
			{
				Name:  "list",
				Usage: "List the route targets on a binding (with optional family/direction filter)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true},
					&cli.StringFlag{Name: "family", Usage: "Filter by family"},
					&cli.StringFlag{Name: "direction", Usage: "Filter by import / export"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.VrfBgp.ListRouteTargets(context.Background(),
						connect.NewRequest(&v1.ListRouteTargetsRequest{
							VrfName:   c.String("vrf"),
							Family:    c.String("family"),
							Direction: c.String("direction"),
						}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.GetFamilies())
					}
					headers := []string{"FAMILY", "RT", "DIRECTION"}
					var rows [][]string
					for _, fam := range resp.Msg.GetFamilies() {
						for _, rt := range fam.GetRouteTargets() {
							rows = append(rows, []string{fam.GetFamily(), rt.GetRt(), rt.GetDirection()})
						}
					}
					printTable(headers, rows)
					return nil
				},
			},
			{
				Name:        "batch",
				Usage:       "Apply a sequence of RT add/remove ops atomically (rollback on failure)",
				Description: vpnImportRemovalNote,
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true},
					&cli.StringFlag{Name: "from-file", Required: true, Usage: "YAML/JSON file listing ops (see docs/dev/cli_vrf_bgp.md)"},
				},
				Action: func(c *cli.Context) error {
					ops, err := loadBatchOpsFile(c.String("from-file"))
					if err != nil {
						return err
					}
					clients := clientsFromContext(c)
					resp, err := clients.VrfBgp.BatchModifyRouteTargets(context.Background(),
						connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
							VrfName: c.String("vrf"),
							Ops:     ops,
						}))
					if err != nil {
						return err
					}
					return printBindingResult(c, resp.Msg.GetBinding(), "Batched")
				},
			},
		},
	}
}

func vrfBgpFamilyCommand() *cli.Command {
	return &cli.Command{
		Name:  "family",
		Usage: "Manage address-family entries on a VRF binding",
		Subcommands: []*cli.Command{
			{
				Name:  "add",
				Usage: "Add a new family entry (empty RT set OK)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true},
					&cli.StringFlag{Name: "family", Required: true},
					&cli.StringSliceFlag{Name: "rt", Usage: "Initial RTs: RT[:DIRECTION] (repeatable, family inferred from --family)"},
				},
				Action: func(c *cli.Context) error {
					cfg, err := parseFamilyRTs(c.String("family"), c.StringSlice("rt"))
					if err != nil {
						return err
					}
					clients := clientsFromContext(c)
					resp, err := clients.VrfBgp.AddFamily(context.Background(),
						connect.NewRequest(&v1.AddFamilyRequest{
							VrfName: c.String("vrf"),
							Family:  c.String("family"),
							Config:  cfg,
						}))
					if err != nil {
						return err
					}
					return printBindingResult(c, resp.Msg.GetBinding(), "AddedFamily")
				},
			},
			{
				Name:        "remove",
				Usage:       "Remove a family entry from a binding",
				Description: vpnImportRemovalNote,
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "vrf", Required: true},
					&cli.StringFlag{Name: "family", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.VrfBgp.RemoveFamily(context.Background(),
						connect.NewRequest(&v1.RemoveFamilyRequest{
							VrfName: c.String("vrf"),
							Family:  c.String("family"),
						}))
					if err != nil {
						return err
					}
					return printBindingResult(c, resp.Msg.GetBinding(), "RemovedFamily")
				},
			},
		},
	}
}

// parseRTFlags expands repeated --rt FAMILY:RT[:DIRECTION] flags into the
// proto families map. The last colon-separated token is treated as direction
// only when it matches a known direction word; otherwise the entire tail is
// the RT itself, so IP-form RTs like "10.0.0.1:200" round-trip correctly.
func parseRTFlags(rts []string) (map[string]*v1.VrfBgpFamily, error) {
	if len(rts) == 0 {
		return nil, nil
	}
	out := make(map[string]*v1.VrfBgpFamily)
	for _, raw := range rts {
		fam, rt, dir, err := parseOneRTFlag(raw)
		if err != nil {
			return nil, err
		}
		entry, ok := out[fam]
		if !ok {
			entry = &v1.VrfBgpFamily{}
			out[fam] = entry
		}
		entry.RouteTargets = append(entry.RouteTargets, &v1.VrfBgpRouteTarget{Rt: rt, Direction: dir})
	}
	return out, nil
}

// parseFamilyRTs is the family-scoped variant: --rt entries on `family add`
// omit the leading FAMILY: token because the family comes from --family.
// So --rt 65000:200:import expands to {rt:65000:200, dir:import}.
func parseFamilyRTs(fam string, rts []string) (*v1.VrfBgpFamily, error) {
	out := &v1.VrfBgpFamily{}
	for _, raw := range rts {
		rt, dir, err := splitRTAndDirection(raw)
		if err != nil {
			return nil, fmt.Errorf("family %q --rt %q: %w", fam, raw, err)
		}
		out.RouteTargets = append(out.RouteTargets, &v1.VrfBgpRouteTarget{Rt: rt, Direction: dir})
	}
	return out, nil
}

func parseOneRTFlag(raw string) (family, rt, direction string, err error) {
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) < 2 {
		return "", "", "", fmt.Errorf("--rt %q: want FAMILY:RT (RT is ASN:value or IP:value)", raw)
	}
	rt, direction, err = splitRTAndDirection(parts[1])
	if err != nil {
		return "", "", "", fmt.Errorf("--rt %q: %w", raw, err)
	}
	return parts[0], rt, direction, nil
}

// splitRTAndDirection peels an optional trailing direction word ("import",
// "export", "both") off the colon-separated input; the rest is the RT.
// An RT needs at least one colon (ASN:value or IP:value).
func splitRTAndDirection(s string) (rt, direction string, err error) {
	parts := strings.Split(s, ":")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("RT %q: want ASN:value or IP:value", s)
	}
	switch last := strings.ToLower(parts[len(parts)-1]); last {
	case "import", "export", "both":
		if len(parts) < 3 {
			return "", "", fmt.Errorf("RT %q: direction without an RT", s)
		}
		return strings.Join(parts[:len(parts)-1], ":"), last, nil
	default:
		return s, "", nil
	}
}

// printPendingFamilies prints why each family marked pending in the table
// has no effect.
func printPendingFamilies(bindings []*v1.VrfBgpBinding) {
	for _, b := range bindings {
		fams := make([]string, 0, len(b.GetFamilies()))
		for fam, policy := range b.GetFamilies() {
			if policy.GetPendingReason() != "" {
				fams = append(fams, fam)
			}
		}
		sort.Strings(fams)
		for _, fam := range fams {
			fmt.Printf("pending %s family %s: %s\n", b.GetVrfName(), fam, b.GetFamilies()[fam].GetPendingReason())
		}
	}
}

// renderFamilies returns a one-line summary "fam=[rt(dir),rt(dir);...]"
// for `vrf-bgp list`. Families are sorted alphabetically; RTs keep their
// server-supplied registration order.
func renderFamilies(in map[string]*v1.VrfBgpFamily) string {
	if len(in) == 0 {
		return "-"
	}
	famKeys := make([]string, 0, len(in))
	for k := range in {
		famKeys = append(famKeys, k)
	}
	sort.Strings(famKeys)
	parts := make([]string, 0, len(famKeys))
	for _, fam := range famKeys {
		rts := in[fam].GetRouteTargets()
		entries := make([]string, 0, len(rts))
		for _, rt := range rts {
			dir := rt.GetDirection()
			if dir == "" {
				dir = "both"
			}
			entries = append(entries, fmt.Sprintf("%s(%s)", rt.GetRt(), dir))
		}
		pending := ""
		if in[fam].GetPendingReason() != "" {
			pending = " (pending)"
		}
		parts = append(parts, fmt.Sprintf("%s=[%s]%s", fam, strings.Join(entries, ","), pending))
	}
	return strings.Join(parts, "; ")
}

// renderEndpointBehavior shows a binding's endpoint behavior for
// `vrf-bgp list`: "-" for the built-in End.DT4 / End.DT6, hex otherwise,
// as the plugin commands show a claimed behavior.
func renderEndpointBehavior(b uint32) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("0x%04X", b)
}

// batchOpsFile is the YAML/JSON shape for `vbctl vrf-bgp rt batch --from-file`.
// Ops are applied in array order; a single invalid op rolls back the batch.
type batchOpsFile struct {
	Ops []batchOp `yaml:"ops" json:"ops"`
}

type batchOp struct {
	Kind      string `yaml:"kind" json:"kind"` // add / remove
	Family    string `yaml:"family" json:"family"`
	RT        string `yaml:"rt" json:"rt"`
	Direction string `yaml:"direction,omitempty" json:"direction,omitempty"`
}

func loadBatchOpsFile(path string) ([]*v1.RouteTargetOp, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var doc batchOpsFile
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	out := make([]*v1.RouteTargetOp, 0, len(doc.Ops))
	for i, op := range doc.Ops {
		kind, err := batchKind(op.Kind)
		if err != nil {
			return nil, fmt.Errorf("ops[%d]: %w", i, err)
		}
		out = append(out, &v1.RouteTargetOp{
			Kind:        kind,
			Family:      op.Family,
			RouteTarget: &v1.VrfBgpRouteTarget{Rt: op.RT, Direction: op.Direction},
		})
	}
	return out, nil
}

func batchKind(s string) (v1.RouteTargetOp_Kind, error) {
	switch strings.ToLower(s) {
	case "add":
		return v1.RouteTargetOp_KIND_ADD, nil
	case "remove":
		return v1.RouteTargetOp_KIND_REMOVE, nil
	default:
		return v1.RouteTargetOp_KIND_UNSPECIFIED, fmt.Errorf("kind %q: want add/remove", s)
	}
}

// printBindingResult emits either JSON of the updated binding (so scripts
// can re-read state) or a one-line tag + vrf_name for terminal use.
func printBindingResult(c *cli.Context, b *v1.VrfBgpBinding, tag string) error {
	if useJSON(c) {
		return printJSON(b)
	}
	fmt.Printf("%s: %s\n", tag, b.GetVrfName())
	return nil
}

// csvFlag splits a comma-separated CLI flag into a slice, trimming each
// element and dropping empties, returning nil for an empty flag.
func csvFlag(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
