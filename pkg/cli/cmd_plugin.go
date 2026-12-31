package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/urfave/cli/v2"
)

// readPluginELF reads a plugin ELF, stopping one byte past the size the
// daemon accepts, so that a device or a pipe given as the file is not read
// without end.
func readPluginELF(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read BPF ELF file %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, bpf.MaxPluginELFSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read BPF ELF file %s: %w", path, err)
	}
	if len(raw) > bpf.MaxPluginELFSize {
		return nil, fmt.Errorf("BPF ELF file %s is larger than the limit of %d bytes", path, bpf.MaxPluginELFSize)
	}
	return raw, nil
}

// pluginMapTypesCSV joins bpf.PluginRegistrableMapTypes with ", " so --type
// help strings stay in sync with the set of PROG_ARRAYs a plugin may
// register into (one place to add new map types when more plugin slots
// open up).
func pluginMapTypesCSV() string {
	return strings.Join(bpf.PluginRegistrableMapTypes, ", ")
}

func pluginCommand() *cli.Command {
	return &cli.Command{
		Name:  "plugin",
		Usage: "Manage BPF plugins",
		Subcommands: []*cli.Command{
			cplaneSubcommand(),
			{
				Name:  "validate",
				Usage: "Validate a plugin ELF locally (no server contact)",
				Description: "Exit codes: 0=OK, 1=validation failure, 2=file/parse error or an unknown --type.\n" +
					"Use in CI to catch contract violations before upload.",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "prog", Required: true, Usage: "Path to compiled BPF ELF object file"},
					&cli.StringFlag{Name: "program", Required: true, Usage: "BPF program function name in the ELF"},
					&cli.StringFlag{Name: "type", Usage: "Slot type the plugin is for, to check its tail calls against: " + pluginMapTypesCSV()},
				},
				Action: func(c *cli.Context) error {
					elfPath := c.String("prog")
					programName := c.String("program")
					if t := c.String("type"); t != "" && !slices.Contains(bpf.PluginRegistrableMapTypes, t) {
						return cli.Exit(fmt.Errorf("unknown --type %q (expected one of %s)", t, pluginMapTypesCSV()), 2)
					}

					elfBytes, err := readPluginELF(elfPath)
					if err != nil {
						return cli.Exit(err, 2)
					}
					spec, err := bpf.LoadPluginCollectionSpec(elfBytes)
					if err != nil {
						return cli.Exit(fmt.Errorf("failed to parse BPF ELF %s: %w", elfPath, err), 2)
					}
					// CLI is the shift-left path: always enforce the RO-write
					// check so plugin authors get the same answer they would get
					// from the server with `validate.ro_enforce: enforce`. The
					// daemon may still default to warn-only during the staged
					// rollout (see config.ValidateConfig).
					if _, err := bpf.ValidatePluginForSlot(spec, programName, c.String("type"), bpf.SharedReadOnlyMapNamesSet()); err != nil {
						return cli.Exit(err, 1)
					}
					fmt.Printf("OK: %s (program=%s) passes plugin contract\n", elfPath, programName)
					return nil
				},
			},
			{
				Name:  "register",
				Usage: "Register a BPF plugin into a tail call slot",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "type", Required: true, Usage: "PROG_ARRAY target: " + pluginMapTypesCSV()},
					&cli.UintFlag{Name: "index", Required: true, Usage: "Plugin slot index (endpoint: 32-63, headend: 16-31)"},
					&cli.StringFlag{Name: "prog", Required: true, Usage: "Path to compiled BPF ELF object file"},
					&cli.StringFlag{Name: "program", Required: true, Usage: "BPF program function name in the ELF (e.g., plugin_counter)"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)

					elfPath := c.String("prog")
					elfBytes, err := readPluginELF(elfPath)
					if err != nil {
						return err
					}

					index, err := uint32Flag(c, "index")
					if err != nil {
						return err
					}
					req := &v1.PluginRegisterRequest{
						MapType: c.String("type"),
						Index:   index,
						BpfElf:  elfBytes,
						Program: c.String("program"),
					}

					_, err = clients.Plugin.PluginRegister(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}

					fmt.Printf("Plugin registered: type=%s index=%d prog=%s program=%s\n",
						req.MapType, req.Index, elfPath, req.Program)
					return nil
				},
			},
			{
				Name:  "unregister",
				Usage: "Unregister a BPF plugin from a tail call slot",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "type", Required: true, Usage: "PROG_ARRAY target: " + pluginMapTypesCSV()},
					&cli.UintFlag{Name: "index", Required: true, Usage: "Plugin slot index to clear"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)

					index, err := uint32Flag(c, "index")
					if err != nil {
						return err
					}
					req := &v1.PluginUnregisterRequest{
						MapType: c.String("type"),
						Index:   index,
					}

					_, err = clients.Plugin.PluginUnregister(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}

					fmt.Printf("Plugin unregistered: type=%s index=%d\n", req.MapType, req.Index)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List registered plugins",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "type", Usage: "Filter by map type: " + pluginMapTypesCSV()},
					&cli.BoolFlag{Name: "verbose", Aliases: []string{"v"}, Usage: "Show map linkage (shared/owned)"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					req := &v1.PluginListRequest{MapTypeFilter: c.String("type")}
					resp, err := clients.Plugin.PluginList(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.GetPlugins())
					}
					tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
					if _, err := fmt.Fprintln(tw, "MAP_TYPE\tSLOT\tPROGRAM\tAUX_TYPE\tREGISTERED"); err != nil {
						return err
					}
					for _, p := range resp.Msg.Plugins {
						aux := "-"
						if p.HasAuxType {
							aux = p.AuxTypeName
							if aux == "" {
								aux = "(anonymous)"
							}
						}
						ts := ""
						if p.RegisteredAt != nil {
							ts = p.RegisteredAt.AsTime().UTC().Format("2006-01-02T15:04:05Z")
						}
						if _, err := fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", p.MapType, p.Slot, p.Program, aux, ts); err != nil {
							return err
						}
					}
					if err := tw.Flush(); err != nil {
						return err
					}
					if c.Bool("verbose") {
						for _, p := range resp.Msg.Plugins {
							fmt.Printf("  %s/%d:\n", p.MapType, p.Slot)
							fmt.Printf("    shared_ro: [%s]\n", strings.Join(p.SharedRoNames, ", "))
							fmt.Printf("    shared_rw: [%s]\n", strings.Join(p.SharedRwNames, ", "))
							fmt.Printf("    owned:     [%s]\n", strings.Join(p.OwnedMapNames, ", "))
						}
					}
					return nil
				},
			},
			pluginAuxCommand(),
		},
	}
}

// pluginAuxCommand groups the four PluginAux RPCs (alloc / update / get /
// free) so plugin state can be prepared and updated without going through a
// SidFunction create cycle. Each subcommand requires --map-type and --slot,
// matching the owner tag the server derives server-side.
func pluginAuxCommand() *cli.Command {
	typeFlag := &cli.StringFlag{Name: "map-type", Required: true, Usage: "Plugin map type: " + pluginMapTypesCSV()}
	slotFlag := &cli.UintFlag{Name: "slot", Required: true, Usage: "Plugin PROG_ARRAY slot (endpoint >= 32, headend >= 16)"}
	jsonFlag := &cli.StringFlag{Name: "json", Usage: "JSON payload encoded via the plugin's <program>_aux BTF type"}
	jsonFileFlag := &cli.StringFlag{Name: "json-file", Usage: "Path to plugin aux JSON (exclusive with --json and --raw)"}
	rawFlag := &cli.StringFlag{Name: "raw", Usage: "Raw payload as hex (<= 256 bytes). Mutually exclusive with --json"}
	indexFlag := &cli.UintFlag{Name: "index", Required: true, Usage: "Aux index previously returned by PluginAuxAlloc"}

	parsePayload := func(c *cli.Context) (jsonStr string, rawBytes []byte, err error) {
		selected := 0
		for _, name := range []string{"json", "json-file", "raw"} {
			if c.IsSet(name) {
				selected++
			}
		}
		if selected > 1 {
			return "", nil, fmt.Errorf("--json, --json-file and --raw are mutually exclusive")
		}
		jsonStr = c.String("json")
		if c.IsSet("json-file") {
			data, readErr := os.ReadFile(c.String("json-file"))
			if readErr != nil {
				return "", nil, fmt.Errorf("read --json-file: %w", readErr)
			}
			jsonStr = string(data)
		}
		rawHex := c.String("raw")
		if jsonStr != "" && rawHex != "" {
			return "", nil, fmt.Errorf("--json and --raw are mutually exclusive")
		}
		if rawHex != "" {
			rawBytes, err = hex.DecodeString(rawHex)
			if err != nil {
				return "", nil, fmt.Errorf("--raw is not valid hex: %w", err)
			}
		}
		return jsonStr, rawBytes, nil
	}

	return &cli.Command{
		Name:  "aux",
		Usage: "Allocate / update / read / free plugin aux entries",
		Subcommands: []*cli.Command{
			{
				Name:  "alloc",
				Usage: "Reserve an aux index and write payload",
				Flags: []cli.Flag{typeFlag, slotFlag, jsonFlag, jsonFileFlag, rawFlag},
				Action: func(c *cli.Context) error {
					js, raw, err := parsePayload(c)
					if err != nil {
						return err
					}
					if js == "" && len(raw) == 0 {
						return fmt.Errorf("one of --json, --json-file or --raw is required")
					}
					clients := clientsFromContext(c)
					slot, err := uint32Flag(c, "slot")
					if err != nil {
						return err
					}
					req := &v1.PluginAuxAllocRequest{
						MapType: c.String("map-type"),
						Slot:    slot,
					}
					if js != "" {
						req.Payload = &v1.PluginAuxAllocRequest_Json{Json: js}
					} else {
						req.Payload = &v1.PluginAuxAllocRequest_Raw{Raw: raw}
					}
					resp, err := clients.Plugin.PluginAuxAlloc(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					fmt.Printf("Allocated plugin_aux_index=%d\n", resp.Msg.Index)
					return nil
				},
			},
			{
				Name:  "update",
				Usage: "Rewrite payload at an existing aux index",
				Flags: []cli.Flag{typeFlag, slotFlag, indexFlag, jsonFlag, jsonFileFlag, rawFlag},
				Action: func(c *cli.Context) error {
					js, raw, err := parsePayload(c)
					if err != nil {
						return err
					}
					if js == "" && len(raw) == 0 {
						return fmt.Errorf("one of --json, --json-file or --raw is required")
					}
					clients := clientsFromContext(c)
					index, err := uint32Flag(c, "index")
					if err != nil {
						return err
					}
					slot, err := uint32Flag(c, "slot")
					if err != nil {
						return err
					}
					req := &v1.PluginAuxUpdateRequest{
						Index:   index,
						MapType: c.String("map-type"),
						Slot:    slot,
					}
					if js != "" {
						req.Payload = &v1.PluginAuxUpdateRequest_Json{Json: js}
					} else {
						req.Payload = &v1.PluginAuxUpdateRequest_Raw{Raw: raw}
					}
					_, err = clients.Plugin.PluginAuxUpdate(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					fmt.Printf("Updated plugin_aux_index=%d\n", req.Index)
					return nil
				},
			},
			{
				Name:  "get",
				Usage: "Read raw bytes from an aux index",
				Flags: []cli.Flag{typeFlag, slotFlag, indexFlag},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					index, err := uint32Flag(c, "index")
					if err != nil {
						return err
					}
					slot, err := uint32Flag(c, "slot")
					if err != nil {
						return err
					}
					req := &v1.PluginAuxGetRequest{
						Index:   index,
						MapType: c.String("map-type"),
						Slot:    slot,
					}
					resp, err := clients.Plugin.PluginAuxGet(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					fmt.Printf("owner=%s has_aux_type=%v\n", resp.Msg.Owner, resp.Msg.HasAuxType)
					fmt.Printf("raw(hex)=%s\n", hex.EncodeToString(resp.Msg.Raw))
					return nil
				},
			},
			{
				Name:  "free",
				Usage: "Release an aux index back to the allocator",
				Flags: []cli.Flag{typeFlag, slotFlag, indexFlag},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					index, err := uint32Flag(c, "index")
					if err != nil {
						return err
					}
					slot, err := uint32Flag(c, "slot")
					if err != nil {
						return err
					}
					req := &v1.PluginAuxFreeRequest{
						Index:   index,
						MapType: c.String("map-type"),
						Slot:    slot,
					}
					_, err = clients.Plugin.PluginAuxFree(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					fmt.Printf("Freed plugin_aux_index=%d\n", req.Index)
					return nil
				},
			},
			{
				Name:  "purge",
				Usage: "Free the aux indices owned by (map-type, slot) that no SID uses. Run after `plugin unregister` to clean up leftover indices.",
				Flags: []cli.Flag{typeFlag, slotFlag},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					slot, err := uint32Flag(c, "slot")
					if err != nil {
						return err
					}
					req := &v1.PluginAuxPurgeRequest{
						MapType: c.String("map-type"),
						Slot:    slot,
					}
					resp, err := clients.Plugin.PluginAuxPurge(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					fmt.Printf("Purged %d plugin_aux entries from %s/%d\n",
						resp.Msg.PurgedCount, req.MapType, req.Slot)
					if kept := resp.Msg.InUseIndices; len(kept) > 0 {
						fmt.Printf("Kept %d plugin_aux entries that SIDs still use: %v; delete those SIDs and purge again\n",
							len(kept), kept)
					}
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "Enumerate live aux indices. Without --map-type, lists every owner.",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "map-type", Usage: "Filter to one plugin map type (" + pluginMapTypesCSV() + ")"},
					&cli.UintFlag{Name: "slot", Usage: "Restrict to one slot. Only honoured with --match-slot."},
					&cli.BoolFlag{Name: "match-slot", Usage: "Use --slot value as an exact filter."},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					slot, err := uint32Flag(c, "slot")
					if err != nil {
						return err
					}
					req := &v1.PluginAuxListRequest{
						MapType:   c.String("map-type"),
						Slot:      slot,
						MatchSlot: c.Bool("match-slot"),
					}
					resp, err := clients.Plugin.PluginAuxList(context.Background(), connect.NewRequest(req))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Entries)
					}
					tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
					if _, err := fmt.Fprintln(tw, "INDEX\tOWNER"); err != nil {
						return err
					}
					for _, e := range resp.Msg.Entries {
						if _, err := fmt.Fprintf(tw, "%d\t%s\n", e.Index, e.Owner); err != nil {
							return err
						}
					}
					return tw.Flush()
				},
			},
		},
	}
}
