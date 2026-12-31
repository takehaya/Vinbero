package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/urfave/cli/v2"
)

func sidFunctionCommand() *cli.Command {
	return &cli.Command{
		Name:    "sid-function",
		Aliases: []string{"sid"},
		Usage:   "Manage SRv6 SID endpoint functions",
		Subcommands: []*cli.Command{
			sidHoldCommand(),
			{
				Name:  "create",
				Usage: "Create a SID function",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "trigger-prefix", Usage: "IPv6 CIDR (e.g., fc00:1::1/128); mutually exclusive with --locator-ref"},
					&cli.StringFlag{Name: "action", Required: true, Usage: "Endpoint action (e.g., END_DT4, END_B6_ENCAPS_NEXT, END_B6_ENCAPS_REPLACE)"},
					&cli.StringFlag{Name: "locator-ref", Usage: "Mint the trigger prefix from this locator instead of --trigger-prefix (classic actions: /128 service SID; uN/uT/END_LBS: the locator prefix; uA/END_XLBS, uB6 and REPLACE-CSID actions: a prefix with an allocated function CSID)"},
					&cli.UintFlag{Name: "locator-function", Usage: "Pin the function value minted via --locator-ref (omit for auto-allocation, which mints a fresh CSID per create; not applicable to uN/uT/END_LBS)"},
					&cli.StringFlag{Name: "vrf-name", Usage: "VRF device name (for End.DT4/DT6/DT46, uT, and END_T_REPLACE; End.DX4/DX6 ignore it)"},
					&cli.UintFlag{Name: "bd-id", Usage: "Bridge Domain ID (for End.DT2)"},
					&cli.StringFlag{Name: "bridge-name", Usage: "Bridge device name (for End.DT2)"},
					&cli.StringFlag{Name: "src-addr", Usage: "Source IPv6 address"},
					&cli.StringFlag{Name: "dst-addr", Usage: "Destination IPv6 address"},
					&cli.StringFlag{Name: "nexthop", Usage: "Next-hop address (End.X, uA, End.X(REP), End.DX6: IPv6; End.DX4: IPv4); a link-local one names its interface: fe80::1%eth0, or --oif"},
					&cli.UintFlag{Name: "oif", Usage: "Output interface index (required for End.DX2; the interface of a link-local End.X, uA, End.X(REP) or End.DX6 nexthop)"},
					&cli.StringFlag{Name: "flavor", Usage: "SRv6 flavor (PSP, USP, USD)"},
					&cli.StringFlag{Name: "segments", Usage: "Policy segment list, comma-separated IPv6 (End.B6: 1 to 9, End.B6.Encaps and End.M.GTP6.D: 1 to 10)"},
					&cli.StringFlag{Name: "headend-mode", Usage: "Policy mode: H_INSERT or H_INSERT_RED for End.B6, H_ENCAPS or H_ENCAPS_RED for End.B6.Encaps"},
					&cli.UintFlag{Name: "args-offset", Usage: "Args.Mob.Session byte offset in the SID: 0..7 for END_M_GTP4_E, 1..11 for END_M_GTP6_D (required: 0 would overwrite the last SID's locator), 0..11 for END_M_GTP6_E and END_M_GTP6_D_DI (which does not read it) (END_M_GTP4_E/END_M_GTP6_E need a trigger prefix of at most offset*8 bits, e.g. /56 for 7)"},
					&cli.StringFlag{Name: "gtp-v4-src-addr", Usage: "GTP4 outer IPv4 source address (for End.M.GTP4.E)"},
					&cli.UintFlag{Name: "gtp-v4-src-position", Usage: "Extract the GTP4 outer IPv4 source from the outer IPv6 SA at this bit position 0..96 (RFC 9433 6.6, for End.M.GTP4.E; mutually exclusive with --gtp-v4-src-addr)"},
					&cli.UintFlag{Name: "table-id", Usage: "VLAN table ID (for End.DX2V)"},
					&cli.UintFlag{Name: "iface-in", Usage: "Return circuit ifindex (IFACE-IN; required for END_AS/END_AD/END_AM)"},
					&cli.UintFlag{Name: "vlan-in", Usage: "Return circuit VLAN, 0 = untagged (for END_AS/END_AD/END_AM)"},
					&cli.StringFlag{Name: "inner-type", Usage: "Proxy INNER-TYPE: ipv4, ipv6, or l2 (required for END_AS/END_AD/END_AM; END_AM requires ipv6)"},
					&cli.StringFlag{Name: "service-mac", Usage: "Service MAC for static rewrite towards IFACE-OUT; omit to resolve the inner destination via FIB (END_AS/END_AD L3 inner; required for END_AM)"},
					&cli.UintFlag{Name: "hop-limit-margin", Usage: "Tolerated outer hop-limit drift before the dynamic cache refreshes (END_AD only)"},
					&cli.StringFlag{Name: "service-name", Usage: "NF-catalog name of the SR-aware service behind this SID (END_AN only)"},
					&cli.UintFlag{Name: "usid-block-len", Usage: "Locator block length in bits (NEXT including END_B6_ENCAPS_NEXT: 32 by default or 48; REPLACE including END_B6_ENCAPS_REPLACE: required, byte-aligned unless derived from a locator)"},
					&cli.UintFlag{Name: "csid-len", Usage: "C-SID length in bits, including uB6: NEXT 16 (default) or 32; REPLACE 32 (default) or 16"},
					&cli.StringFlag{Name: "target-block", Usage: "End.LBS/End.XLBS target locator block as an IPv6 prefix (END_LBS/END_XLBS/END_LBS_REPLACE/END_XLBS_REPLACE)"},
					&cli.StringFlag{Name: "plugin-aux-hex", Usage: "Plugin-defined aux payload as hex (<= 256 bytes after decode)"},
					&cli.StringFlag{Name: "plugin-aux-json", Usage: "Plugin-defined aux payload as JSON (server encodes via plugin BTF)"},
					&cli.StringFlag{Name: "plugin-aux-json-file", Usage: "Path to a file containing plugin aux JSON"},
					&cli.UintFlag{Name: "plugin-aux-index", Usage: "Reference an aux index previously returned by `plugin aux alloc` (mutually exclusive with --plugin-aux-hex/--plugin-aux-json*)"},
				},
				Action: sidCreateAction,
			},
			{
				Name:  "delete",
				Usage: "Delete a SID function",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "trigger-prefix", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Sid.SidFunctionDelete(context.Background(),
						connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{c.String("trigger-prefix")}}))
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
				Usage: "Delete every SID function entry (requires --yes)",
				Flags: []cli.Flag{
					confirmFlag(),
					&cli.BoolFlag{Name: "release-holds", Usage: "Also end the hold of every address an operator SID left, so any request may use it"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Sid.SidFunctionFlush(context.Background(),
						connect.NewRequest(&v1.SidFunctionFlushRequest{ReleaseHolds: c.Bool("release-holds")}))
					if err != nil {
						return err
					}
					fmt.Printf("Flushed %d SID functions\n", resp.Msg.DeletedCount)
					if c.Bool("release-holds") {
						fmt.Printf("Released %d held SID addresses\n", resp.Msg.ReleasedHoldCount)
					}
					fmt.Println("Note: plugin-owned aux entries are NOT freed by flush.")
					fmt.Println("      Use `vinbero plugin aux list` to see indices and owners.")
					fmt.Println("      Release an unused index with `vinbero plugin aux free --map-type ... --slot ... --index ...`.")
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List all SID functions",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Sid.SidFunctionList(context.Background(),
						connect.NewRequest(&v1.SidFunctionListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.SidFunctions)
					}
					headers := []string{"TRIGGER PREFIX", "ACTION", "FLAVOR", "VRF", "BD_ID", "BRIDGE", "OIF", "TABLE_ID", "IFACE_IN", "INNER"}
					var rows [][]string
					for _, s := range resp.Msg.SidFunctions {
						ifaceIn := ""
						if s.IfaceIn != nil {
							ifaceIn = fmt.Sprintf("%d", s.GetIfaceIn())
						}
						rows = append(rows, []string{
							s.TriggerPrefix,
							formatAction(s.Action),
							formatFlavor(s.Flavor),
							s.VrfName,
							fmt.Sprintf("%d", s.BdId),
							s.BridgeName,
							fmt.Sprintf("%d", s.Oif),
							fmt.Sprintf("%d", s.TableId),
							ifaceIn,
							formatProxyInnerType(s.InnerType),
						})
					}
					printTable(headers, rows)
					return nil
				},
			},
			{
				Name:  "get",
				Usage: "Get a SID function",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "trigger-prefix", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Sid.SidFunctionGet(context.Background(),
						connect.NewRequest(&v1.SidFunctionGetRequest{TriggerPrefix: c.String("trigger-prefix")}))
					if err != nil {
						return err
					}
					return printJSON(resp.Msg.SidFunction)
				},
			},
		},
	}
}

func sidCreateAction(c *cli.Context) error {
	clients := clientsFromContext(c)
	action, err := resolveAction(c.String("action"))
	if err != nil {
		return err
	}
	flavor, headendMode, err := parseSidEnumFlags(c)
	if err != nil {
		return err
	}
	pluginAuxRaw, pluginAuxJSON, pluginAuxIndex, err := parseSidPluginAuxFlags(c)
	if err != nil {
		return err
	}
	locatorRef, err := parseSidLocatorRef(c)
	if err != nil {
		return err
	}
	bdID, err := uint32Flag(c, "bd-id")
	if err != nil {
		return err
	}
	oif, err := uint32Flag(c, "oif")
	if err != nil {
		return err
	}
	argsOffset, err := uint32Flag(c, "args-offset")
	if err != nil {
		return err
	}
	tableID, err := uint32Flag(c, "table-id")
	if err != nil {
		return err
	}

	sid := &v1.SidFunction{
		Action:         action,
		TriggerPrefix:  c.String("trigger-prefix"),
		LocatorRef:     locatorRef,
		SrcAddr:        c.String("src-addr"),
		DstAddr:        c.String("dst-addr"),
		Nexthop:        c.String("nexthop"),
		Flavor:         flavor,
		VrfName:        c.String("vrf-name"),
		BdId:           bdID,
		BridgeName:     c.String("bridge-name"),
		Oif:            oif,
		Segments:       parseCommaSeparatedFlag(c.String("segments")),
		HeadendMode:    headendMode,
		ArgsOffset:     argsOffset,
		GtpV4SrcAddr:   c.String("gtp-v4-src-addr"),
		TableId:        tableID,
		PluginAuxRaw:   pluginAuxRaw,
		PluginAuxJson:  pluginAuxJSON,
		PluginAuxIndex: pluginAuxIndex,
	}
	if err := applySidOptionalFlags(c, sid); err != nil {
		return err
	}

	req := &v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{sid}}
	warnEmptyCreate(len(req.SidFunctions))
	resp, err := clients.Sid.SidFunctionCreate(context.Background(), connect.NewRequest(req))
	if err != nil {
		return err
	}
	return printOperationResult(resp.Msg.Created, resp.Msg.Errors, "SID function")
}

func parseSidEnumFlags(c *cli.Context) (v1.Srv6LocalFlavor, v1.Srv6HeadendBehavior, error) {
	var flavor v1.Srv6LocalFlavor
	if f := c.String("flavor"); f != "" {
		var err error
		flavor, err = resolveFlavor(f)
		if err != nil {
			return 0, 0, err
		}
	}
	var headendMode v1.Srv6HeadendBehavior
	if m := c.String("headend-mode"); m != "" {
		var err error
		headendMode, err = resolveMode(m)
		if err != nil {
			return 0, 0, err
		}
	}
	return flavor, headendMode, nil
}

func parseCommaSeparatedFlag(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func parseSidPluginAuxFlags(c *cli.Context) ([]byte, string, uint32, error) {
	var pluginAuxRaw []byte
	if hx := c.String("plugin-aux-hex"); hx != "" {
		decoded, err := hex.DecodeString(hx)
		if err != nil {
			return nil, "", 0, fmt.Errorf("invalid plugin-aux-hex: %w", err)
		}
		if len(decoded) > bpf.SidAuxPluginRawMax {
			return nil, "", 0, fmt.Errorf("plugin-aux-hex decodes to %d bytes, max %d",
				len(decoded), bpf.SidAuxPluginRawMax)
		}
		pluginAuxRaw = decoded
	}

	pluginAuxJSON := c.String("plugin-aux-json")
	if jsonPath := c.String("plugin-aux-json-file"); jsonPath != "" {
		if pluginAuxJSON != "" {
			return nil, "", 0, fmt.Errorf("--plugin-aux-json and --plugin-aux-json-file are mutually exclusive")
		}
		body, err := os.ReadFile(jsonPath)
		if err != nil {
			return nil, "", 0, fmt.Errorf("read %s: %w", jsonPath, err)
		}
		pluginAuxJSON = string(body)
	}
	if pluginAuxJSON != "" && pluginAuxRaw != nil {
		return nil, "", 0, fmt.Errorf("--plugin-aux-hex and --plugin-aux-json* are mutually exclusive")
	}
	pluginAuxIndex, err := uint32Flag(c, "plugin-aux-index")
	if err != nil {
		return nil, "", 0, err
	}
	if pluginAuxIndex != 0 && (pluginAuxRaw != nil || pluginAuxJSON != "") {
		return nil, "", 0, fmt.Errorf("--plugin-aux-index is mutually exclusive with --plugin-aux-hex and --plugin-aux-json*")
	}
	return pluginAuxRaw, pluginAuxJSON, pluginAuxIndex, nil
}

func parseSidLocatorRef(c *cli.Context) (*v1.LocatorRef, error) {
	name := c.String("locator-ref")
	if name == "" {
		if c.IsSet("locator-function") {
			return nil, fmt.Errorf("--locator-function requires --locator-ref")
		}
		if c.String("trigger-prefix") == "" {
			return nil, fmt.Errorf("either --trigger-prefix or --locator-ref must be set")
		}
		return nil, nil
	}
	if c.String("trigger-prefix") != "" {
		return nil, fmt.Errorf("--locator-ref and --trigger-prefix are mutually exclusive")
	}
	locatorRef := &v1.LocatorRef{Name: name}
	if c.IsSet("locator-function") {
		fn, err := uint32Flag(c, "locator-function")
		if err != nil {
			return nil, err
		}
		locatorRef.Function = &fn
	}
	return locatorRef, nil
}

func optionalUint32Flag(c *cli.Context, name string) (*uint32, error) {
	if !c.IsSet(name) {
		return nil, nil
	}
	v, err := uint32Flag(c, name)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func applySidOptionalFlags(c *cli.Context, sid *v1.SidFunction) error {
	var err error
	// IsSet, not a zero check: position 0 is a valid setting
	// (extract from the very start of the outer IPv6 SA).
	if sid.UsidBlockLen, err = optionalUint32Flag(c, "usid-block-len"); err != nil {
		return err
	}
	if sid.CsidLen, err = optionalUint32Flag(c, "csid-len"); err != nil {
		return err
	}
	if c.IsSet("target-block") {
		tb := c.String("target-block")
		sid.TargetBlock = &tb
	}
	if sid.GtpV4SrcPosition, err = optionalUint32Flag(c, "gtp-v4-src-position"); err != nil {
		return err
	}
	if sid.IfaceIn, err = optionalUint32Flag(c, "iface-in"); err != nil {
		return err
	}
	if sid.VlanIn, err = optionalUint32Flag(c, "vlan-in"); err != nil {
		return err
	}
	if it := c.String("inner-type"); it != "" {
		innerType, err := resolveProxyInnerType(it)
		if err != nil {
			return err
		}
		sid.InnerType = innerType
	}
	if mac := c.String("service-mac"); mac != "" {
		sid.ServiceMac = &mac
	}
	if sid.HopLimitMargin, err = optionalUint32Flag(c, "hop-limit-margin"); err != nil {
		return err
	}
	if name := c.String("service-name"); name != "" {
		sid.ServiceName = &name
	}
	return nil
}
