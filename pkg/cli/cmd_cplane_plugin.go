package cli

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// cplaneSubcommand builds `vbctl plugin cplane`, which manages the
// native or WebAssembly control-plane half of a plugin.
//
// It is a sibling of the data-plane commands rather than an extension of
// them: the two halves are different artifacts with different lifecycles,
// and an operator upgrading a module should not have to restate the eBPF
// slot it has nothing to do with.
func cplaneSubcommand() *cli.Command {
	return &cli.Command{
		Name:  "cplane",
		Usage: "Manage control-plane plugins",
		Subcommands: []*cli.Command{
			{
				Name:  "register",
				Usage: "Register or upgrade a control-plane plugin",
				Description: "Registering a name that is already running replaces that instance.\n" +
					"What the new registration no longer allows is removed at once.\n" +
					"With an input policy, an unchanged registration that inherits the groups and\n" +
					"their sources starts no timer. Otherwise the host keeps eligible outputs until\n" +
					"the new declarations take effect, for up to 5 seconds or stale_seconds if longer.\n" +
					"An unrecovered input failure forces removal before replay.\n" +
					"Without --wasm, run the native implementation selected by --native or --name.\n" +
					"An omitted native version is resolved by the daemon.",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "Plugin name; becomes the owner tag its writes carry"},
					&cli.StringFlag{Name: "wasm", Usage: "Use a WebAssembly module instead of native (exclusive with --native and --native-version)"},
					&cli.StringFlag{Name: "native", Usage: "Statically linked native implementation ID (defaults to --name)"},
					&cli.StringFlag{Name: "native-version", Usage: "Exact native implementation version (defaults to the daemon's catalog version)"},
					&cli.StringFlag{Name: "input-policy", Usage: "JSON input context grants and explicit delegation (input API v1)"},
					&cli.StringFlag{Name: "config", Usage: "Path to the operator config blob handed to the module (optional)"},
					&cli.StringSliceFlag{Name: "family", Usage: "BGP family to deliver (repeatable). Omit for the default families plus ls if explicitly granted by peer. ipv4_unicast is negotiated with peers only and is refused"},
					&cli.StringSliceFlag{
						Name: "capability",
						Usage: "What the plugin may do (repeatable): headend (declare headend encap entries), " +
							"map (populate XDP maps), publish (replace this plugin's key/value pairs), sr_policy (declare SR Policy candidates), advertise (originate BGP routes), local_sid (allocate SIDs from a locator), " +
							"mup (declare MUP uplinks, also needs headend), evpn (declare EVPN bridge-domain forwards). " +
							"Omit to run it able only to observe and to log",
					},
					&cli.StringSliceFlag{
						Name: "locator",
						Usage: "Locator the plugin may allocate local SIDs from (repeatable). " +
							"It also bounds the IPv6 unicast prefixes it may advertise",
					},
					&cli.StringSliceFlag{
						Name: "vrf",
						Usage: "VRF the plugin may use for VPN routes, headend entries and local SID decapsulation (repeatable). " +
							"The route distinguisher and route targets come from that VRF's binding",
					},
					&cli.StringSliceFlag{
						Name: "probe-dst", Usage: "IPv6 prefix the plugin may probe (repeatable, CIDR)",
					},
					&cli.StringSliceFlag{
						Name: "headend-prefix",
						Usage: "Destination prefix within which the plugin may install headend entries (repeatable, CIDR). " +
							"Headend maps use the VRF and destination prefix as the key. " +
							"For a non-global VRF, also grant access with --vrf",
					},
					&cli.UintSliceFlag{
						Name: "headend-v4-slot",
						Usage: "headend_v4 PROG_ARRAY slot this plugin's data-plane half occupies (repeatable, 16-31). " +
							"The v4 and v6 headend arrays share slot numbers but are separate programs, so this grant " +
							"does not imply the v6 slot of the same number",
					},
					&cli.UintSliceFlag{
						Name:  "headend-v6-slot",
						Usage: "headend_v6 PROG_ARRAY slot this plugin's data-plane half occupies (repeatable, 16-31)",
					},
					&cli.UintSliceFlag{
						Name:  "endpoint-slot",
						Usage: "Endpoint PROG_ARRAY slot this plugin's data-plane half occupies (repeatable, 32-63)",
					},
					&cli.UintSliceFlag{
						Name:  "prefix-sid-sub-sub-tlv",
						Usage: "Custom SRv6 Prefix-SID Information Sub-Sub-TLV type this plugin may attach (repeatable, 2-254)",
					},
					&cli.UintSliceFlag{
						Name:  "large-community-admin",
						Usage: "RFC 8092 BGP Large Community 4-octet Global Administrator ASN this plugin may originate (repeatable)",
					},
					&cli.StringSliceFlag{
						Name:  "opaque-family",
						Usage: "Operator-defined opaque BGP family name this plugin may originate (repeatable)",
					},
					&cli.StringSliceFlag{
						Name: "advertise-prefix", Usage: "Exact IPv6 prefix outside locator space (repeatable)",
					},
					&cli.StringSliceFlag{
						Name: "observe", Usage: "link:<pattern>, route:<vrf>:<prefix>, peer:<address> for BGP session state, map:<slot type>:<slot>/<name> or plugin:<name> (repeatable)",
					},
					&cli.StringSliceFlag{Name: "map", Usage: "Private XDP map, e.g. headend_v4:16/backends (repeatable)"},
					&cli.StringSliceFlag{Name: "sr-policy-color", Usage: "Node-wide color or inclusive range, e.g. 100-199 (repeatable)"},
					&cli.StringSliceFlag{Name: "sr-policy-endpoint", Usage: "IPv6 endpoint prefix (repeatable)"},
					&cli.UintFlag{Name: "sr-policy-max-preference", Usage: "Maximum candidate preference (default 100)"},
					&cli.UintFlag{
						Name: "tick-ms",
						Usage: "Drive the plugin's periodic callback every N milliseconds; " +
							"omit to leave it undriven, which suits a purely event-driven plugin",
					},
					&cli.StringSliceFlag{
						Name: "behavior",
						Usage: "SRv6 endpoint behavior codepoint this plugin claims (repeatable, decimal or 0x-prefixed). " +
							"Routes naming one are withheld from vinbero's own appliers",
					},
				},
				Action: func(c *cli.Context) error {
					wasmPath, nativeID := c.String("wasm"), c.String("native")
					if c.IsSet("wasm") && wasmPath == "" {
						return fmt.Errorf("--wasm requires a module path")
					}
					if c.IsSet("wasm") && (c.IsSet("native") || c.IsSet("native-version")) {
						return fmt.Errorf("--wasm cannot be combined with --native or --native-version")
					}
					backend := "native"
					var wasm []byte
					var err error
					if wasmPath != "" {
						backend = "wasm"
						wasm, err = os.ReadFile(wasmPath)
						if err != nil {
							return fmt.Errorf("read module: %w", err)
						}
					}
					var config []byte
					if path := c.String("config"); path != "" {
						config, err = os.ReadFile(path)
						if err != nil {
							return fmt.Errorf("read config: %w", err)
						}
					}
					behaviors, err := parseBehaviorFlags(c.StringSlice("behavior"))
					if err != nil {
						return err
					}
					scope, err := buildRegisterScope(c)
					if err != nil {
						return err
					}
					tickMs, err := uint32Flag(c, "tick-ms")
					if err != nil {
						return err
					}
					var input *v1.CplaneInputPolicy
					if path := c.String("input-policy"); path != "" {
						data, err := os.ReadFile(path)
						if err != nil {
							return fmt.Errorf("read input policy: %w", err)
						}
						input = &v1.CplaneInputPolicy{}
						if err := protojson.Unmarshal(data, input); err != nil {
							return fmt.Errorf("input policy: %w", err)
						}
					}
					clients := clientsFromContext(c)
					resp, err := clients.Plugin.CplanePluginRegister(c.Context,
						connect.NewRequest(&v1.CplanePluginRegisterRequest{
							Backend: backend, NativeId: nativeID, NativeVersion: c.String("native-version"),
							Input:             input,
							Name:              c.String("name"),
							Wasm:              wasm,
							Config:            config,
							Families:          c.StringSlice("family"),
							EndpointBehaviors: behaviors,
							Capabilities:      c.StringSlice("capability"),
							TickIntervalMs:    tickMs,
							Scope:             scope,
						}))
					if err != nil {
						return err
					}
					if tickMs > 0 && time.Duration(tickMs)*time.Millisecond < v1.MinTickInterval {
						fmt.Fprintf(os.Stderr, "Warning: --tick-ms %d rounded up to %d ms\n", tickMs, v1.MinTickInterval.Milliseconds())
					}
					for _, cp := range behaviors {
						if cp < vrfbgp.MinClaimedEndpointBehavior || cp > vrfbgp.MaxClaimedEndpointBehavior {
							fmt.Fprintf(os.Stderr, "Warning: --behavior %#x cannot be used as a VRF binding's endpoint_behavior\n", cp)
						}
					}
					verb := "Registered"
					if resp.Msg.GetReplaced() {
						verb = "Upgraded"
					}
					fmt.Printf("%s control-plane plugin %q\n", verb, c.String("name"))
					return nil
				},
			},
			{
				Name:  "unregister",
				Usage: "Stop a control-plane plugin and remove the state it owns",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "Plugin name"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					_, err := clients.Plugin.CplanePluginUnregister(c.Context,
						connect.NewRequest(&v1.CplanePluginUnregisterRequest{Name: c.String("name")}))
					if err != nil {
						return err
					}
					fmt.Printf("Unregistered control-plane plugin %q\n", c.String("name"))
					return nil
				},
			},
			{
				Name:   "publications",
				Usage:  "Read a snapshot of a plugin's published key/value pairs",
				Flags:  []cli.Flag{&cli.StringFlag{Name: "name", Required: true, Usage: "Publisher name"}},
				Action: cplanePublications,
			},
			{
				Name:  "stats",
				Usage: "Report what each plugin is doing and holding",
				Description: "A sandboxed plugin is otherwise unobservable: one that has fallen\n" +
					"behind, one restarting in a loop and one with nothing to do all look\n" +
					"the same from outside. DROPPED, RESTARTS and QUARANTINED are what tell\n" +
					"them apart; PENDING counts declarations stuck on something that does\n" +
					"not exist yet, and SINCE is when the running instance started -- a\n" +
					"plugin restarting in a loop is one whose SINCE keeps moving. The last\n" +
					"columns show what it owns against its quota.\n\n" +
					"Plugins the store held that would not start are listed separately:\n" +
					"they are not running, but the daemon still holds their state and the\n" +
					"behaviors claimed on their behalf, so routes carrying those reach\n" +
					"nothing. Use 'unregister' to clean up their forwarding state. See\n" +
					"'forget --help' if headend cleanup fails.",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Usage: "Report one plugin instead of all of them"},
				},
				Action: cplanePluginStatsAction,
			},
			{
				Name:      "forget",
				Usage:     "Drop a plugin that could not be restored",
				ArgsUsage: "--name <plugin> [--force]",
				Description: "Removes it from the store and releases the endpoint behaviors and\n" +
					"the MUP and EVPN routes still held on its behalf, so a plugin that\n" +
					"will not start stops withholding routes from everything else.\n\n" +
					"Use 'unregister' to clean up forwarding state. If headend cleanup\n" +
					"fails, --force leaves headends and owner records in the maps even\n" +
					"when ownership cannot be read. All other checks still apply.",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "Plugin to forget"},
					&cli.BoolFlag{Name: "force", Usage: "Release claims even if headends remain and may still forward traffic"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					req := &v1.CplanePluginForgetRequest{Name: c.String("name")}
					if force := c.Bool("force"); force {
						req.Force = &force
					}
					if _, err := clients.Plugin.CplanePluginForget(c.Context, connect.NewRequest(req)); err != nil {
						return err
					}
					fmt.Printf("Forgot control-plane plugin %q\n", c.String("name"))
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List registered control-plane plugins, including stopped plugins",
				Description: "Use 'vinbero plugin cplane stats' to check each plugin's state and see " +
					"which plugins failed to restore.",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Plugin.CplanePluginList(c.Context,
						connect.NewRequest(&v1.CplanePluginListRequest{}))
					if err != nil {
						return err
					}
					plugins := resp.Msg.GetPlugins()
					if useJSON(c) {
						return printJSON(plugins)
					}
					if len(plugins) == 0 {
						fmt.Println("No control-plane plugins registered")
						return nil
					}
					w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
					if _, err := fmt.Fprintln(w, "NAME"); err != nil {
						return err
					}
					for _, p := range plugins {
						if _, err := fmt.Fprintf(w, "%s\n", p.GetName()); err != nil {
							return err
						}
					}
					return w.Flush()
				},
			},
		},
	}
}

func hasCplaneScope(s *v1.CplanePluginScope) bool {
	return len(s.GetLocators()) > 0 || len(s.GetVrfs()) > 0 || len(s.GetHeadendPrefixes()) > 0 ||
		len(s.GetHeadendV4Slots()) > 0 || len(s.GetHeadendV6Slots()) > 0 || len(s.GetEndpointSlots()) > 0 ||
		len(s.GetPrefixSidSubSubTlvs()) > 0 || len(s.GetLargeCommunityAdmins()) > 0 ||
		len(s.GetAdvertisePrefixes()) > 0 || len(s.GetObserve()) > 0 || len(s.GetOpaqueFamilies()) > 0 || len(s.GetProbeDestinations()) > 0 ||
		len(s.GetSrPolicyColors()) > 0 || len(s.GetSrPolicyEndpoints()) > 0 || s.GetSrPolicyMaxPreference() != 0 || len(s.GetMaps()) > 0
}

func buildRegisterScope(c *cli.Context) (*v1.CplanePluginScope, error) {
	headendV4Slots, err := uintSliceToUint32("headend-v4-slot", c.UintSlice("headend-v4-slot"))
	if err != nil {
		return nil, err
	}
	headendV6Slots, err := uintSliceToUint32("headend-v6-slot", c.UintSlice("headend-v6-slot"))
	if err != nil {
		return nil, err
	}
	endpointSlots, err := uintSliceToUint32("endpoint-slot", c.UintSlice("endpoint-slot"))
	if err != nil {
		return nil, err
	}
	subSubTLVs, err := uintSliceToUint32("prefix-sid-sub-sub-tlv", c.UintSlice("prefix-sid-sub-sub-tlv"))
	if err != nil {
		return nil, err
	}
	lcAdmins, err := uintSliceToUint32("large-community-admin", c.UintSlice("large-community-admin"))
	if err != nil {
		return nil, err
	}
	pref := c.Uint("sr-policy-max-preference")
	if pref > math.MaxUint32 {
		return nil, fmt.Errorf("sr-policy-max-preference exceeds uint32")
	}
	return &v1.CplanePluginScope{
		Maps:                  c.StringSlice("map"),
		SrPolicyColors:        c.StringSlice("sr-policy-color"),
		SrPolicyEndpoints:     c.StringSlice("sr-policy-endpoint"),
		SrPolicyMaxPreference: uint32(pref),
		Locators:              c.StringSlice("locator"),
		Vrfs:                  c.StringSlice("vrf"),
		HeadendPrefixes:       c.StringSlice("headend-prefix"),
		ProbeDestinations:     c.StringSlice("probe-dst"),
		HeadendV4Slots:        headendV4Slots,
		HeadendV6Slots:        headendV6Slots,
		EndpointSlots:         endpointSlots,
		PrefixSidSubSubTlvs:   subSubTLVs,
		LargeCommunityAdmins:  lcAdmins,
		OpaqueFamilies:        c.StringSlice("opaque-family"),
		AdvertisePrefixes:     c.StringSlice("advertise-prefix"),
		Observe:               c.StringSlice("observe"),
	}, nil
}

// printCplaneScopes reports what each plugin may name, for the plugins
// that may name anything.
func printCplaneScopes(plugins []*v1.CplanePluginStat) error {
	var scoped []*v1.CplanePluginStat
	for _, p := range plugins {
		if hasCplaneScope(p.GetScope()) {
			scoped = append(scoped, p)
		}
	}
	if len(scoped) == 0 {
		return nil
	}
	fmt.Println()
	fmt.Println("Scopes:")
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "NAME\tLOCATORS\tVRFS\tHEADEND PREFIXES\tHEADEND V4 SLOTS\tHEADEND V6 SLOTS\tENDPOINT SLOTS\tPREFIX-SID SUB-SUB-TLVS\tLARGE COMMUNITY ADMINS\tOPAQUE FAMILIES\tADVERTISE PREFIXES\tOBSERVE\tSR COLORS\tSR ENDPOINTS\tSR MAX PREF\tPROBE DESTINATIONS\tMAPS"); err != nil {
		return err
	}
	for _, p := range scoped {
		s := p.GetScope()
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			p.GetName(),
			joinOrDash(s.GetLocators()),
			joinOrDash(s.GetVrfs()),
			joinOrDash(s.GetHeadendPrefixes()),
			joinOrDash(formatSlots(s.GetHeadendV4Slots())),
			joinOrDash(formatSlots(s.GetHeadendV6Slots())),
			joinOrDash(formatSlots(s.GetEndpointSlots())),
			joinOrDash(formatSlots(s.GetPrefixSidSubSubTlvs())),
			joinOrDash(formatSlots(s.GetLargeCommunityAdmins())),
			joinOrDash(s.GetOpaqueFamilies()), joinOrDash(s.GetAdvertisePrefixes()), joinOrDash(s.GetObserve()), joinOrDash(s.GetSrPolicyColors()), joinOrDash(s.GetSrPolicyEndpoints()), s.GetSrPolicyMaxPreference(), joinOrDash(s.GetProbeDestinations()), joinOrDash(s.GetMaps())); err != nil {
			return err
		}
	}
	return w.Flush()
}

// formatSlots renders slot numbers for the scope table.
func formatSlots(slots []uint32) []string {
	out := make([]string, 0, len(slots))
	for _, s := range slots {
		out = append(out, strconv.FormatUint(uint64(s), 10))
	}
	return out
}

// uintSliceToUint32 narrows the slot flags to what the request carries.
//
// Which slots a plugin may occupy is the daemon's to decide, so the ranges
// are not repeated here. What is checked is that the number survives the
// narrowing: uint is 64 bits on the platforms this runs on, so
// --endpoint-slot 4294967328 would wrap to 32 and be granted as a slot the
// operator never named.
func uintSliceToUint32(flag string, in []uint) ([]uint32, error) {
	out := make([]uint32, 0, len(in))
	for _, v := range in {
		if uint64(v) > math.MaxUint32 {
			return nil, fmt.Errorf("--%s %d out of range (max %d)", flag, v, uint32(math.MaxUint32))
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

// parseBehaviorFlags accepts decimal or 0x-prefixed codepoints. A behavior
// is conventionally written in hex (RFC 8986 numbers them that way), and
// silently reading 0x0013 as decimal 13 would claim the wrong one.
func parseBehaviorFlags(values []string) ([]uint32, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]uint32, 0, len(values))
	for _, v := range values {
		text := strings.TrimSpace(v)
		base := 10
		if lower := strings.ToLower(text); strings.HasPrefix(lower, "0x") {
			text = text[2:]
			base = 16
		}
		n, err := strconv.ParseUint(text, base, 16)
		if err != nil {
			return nil, fmt.Errorf("endpoint behavior %q: %w", v, err)
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

// formatBehaviors renders claimed codepoints the way an operator writes
// them, which is hex: they are SID TLV values, and the IANA Private Use
// range an operator picks from (0x8000-0x87FF) is only recognizable in
// that base.
func formatBehaviors(behaviors []uint32) string {
	if len(behaviors) == 0 {
		return "-"
	}
	out := make([]string, 0, len(behaviors))
	for _, b := range behaviors {
		out = append(out, fmt.Sprintf("0x%04X", b))
	}
	return strings.Join(out, ",")
}

// formatSince renders how long the current instance has been up.
//
// The age matters more than the timestamp: a plugin restarting in a loop
// is one whose age keeps resetting, and that is visible at a glance in a
// column of durations where it is not in a column of clock times.
func formatSince(t time.Time, ok bool) string {
	if !ok || t.IsZero() {
		return "-"
	}
	d := time.Since(t).Round(time.Second)
	if d < 0 {
		d = 0
	}
	return d.String()
}

func nativeImplementationLabel(p *v1.CplanePluginStat) string {
	if p.GetNativeId() == "" {
		return "-"
	}
	return p.GetNativeId() + "@" + p.GetNativeVersion()
}

func cplanePluginStatsAction(c *cli.Context) error {
	clients := clientsFromContext(c)
	resp, err := clients.Plugin.CplanePluginStats(c.Context,
		connect.NewRequest(&v1.CplanePluginStatsRequest{Name: c.String("name")}))
	if err != nil {
		return err
	}
	if useJSON(c) {
		return printJSON(resp.Msg)
	}
	plugins := resp.Msg.GetPlugins()
	unrestored := resp.Msg.GetUnrestored()
	if len(plugins) == 0 && len(unrestored) == 0 {
		fmt.Println("No control-plane plugins registered")
		return nil
	}
	if err := printCplanePluginTable(plugins); err != nil {
		return err
	}
	// The scope is reported in its own block rather than as more columns. It
	// is what a capability may be exercised on, so it is read when checking a
	// grant rather than when watching a plugin run, and four more list-valued
	// columns would push the table past a terminal.
	if err := printCplaneScopes(plugins); err != nil {
		return err
	}
	printCplanePluginInputs(plugins)
	if len(unrestored) == 0 {
		return nil
	}
	return printUnrestoredCplanePlugins(unrestored)
}

func cplanePluginStateLabel(p *v1.CplanePluginStat) string {
	state := "running"
	if p.GetInput() != nil && !p.GetInputReady() {
		state = "replaying"
	}
	if p.GetInputFault() != "" {
		state = "input-incomplete"
	}
	if p.GetCleanupPending() {
		state = "cleanup-pending"
	}
	if p.GetDead() {
		// Its state is still installed; it is simply no longer being fed.
		state = "stopped"
	}
	return state
}

func printCplanePluginTable(plugins []*v1.CplanePluginStat) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if len(plugins) > 0 {
		if _, err := fmt.Fprintln(w,
			"NAME\tBACKEND\tIMPLEMENTATION\tCAPABILITIES\tBEHAVIORS\tSTATE\tSINCE\tDROPPED\tRESTARTS\tQUARANTINED\tSNAPSHOTS\tPENDING\tHEADEND\tADVERTISED\tSIDS\tMEM_PAGES\tFAMILIES\tDELIVERY_IDLE\tSUPPRESSED\tPUBLICATIONS\tPUBLICATION_STATE"); err != nil {
			return err
		}
	}
	for _, p := range plugins {
		caps := strings.Join(p.GetCapabilities(), ",")
		if caps == "" {
			caps = "-"
		}
		families := strings.Join(p.GetFamilies(), ",")
		if families == "" {
			families = "all"
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d/%d\t%d/%d\t%d/%d\t%s\t%s\t%t\t%d\t%d/%d\t%s\n",
			p.GetName(), p.GetBackend(), nativeImplementationLabel(p), caps, formatBehaviors(p.GetEndpointBehaviors()), cplanePluginStateLabel(p),
			formatSince(p.GetSince().AsTime(), p.GetSince() != nil),
			p.GetDroppedEvents(), p.GetRestarts(), p.GetQuarantinedEvents(), p.GetSnapshots(),
			p.GetPendingDeclarations(),
			p.GetHeadendEntries(), p.GetMaxHeadendEntries(),
			p.GetAdvertisedRoutes(), p.GetMaxAdvertisedRoutes(),
			p.GetLocalSids(), p.GetMaxLocalSids(), formatMemoryPages(p), families, p.GetDeliveryIdle(), p.GetSuppressedRoutes(), p.GetPublications(), p.GetMaxPublications(), p.GetPublicationState()); err != nil {
			return err
		}
	}
	return w.Flush()
}

// formatMemoryPages shows a WASM plugin's linear memory as
// current/peak/limit in 64 KiB pages. A native plugin has no bounded guest
// memory and shows "-".
func formatMemoryPages(p *v1.CplanePluginStat) string {
	if p.GetMemoryMaxPages() == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d/%d", p.GetMemoryPages(), p.GetMemoryPeakPages(), p.GetMemoryMaxPages())
}

func printCplanePluginInputs(plugins []*v1.CplanePluginStat) {
	for _, p := range plugins {
		if p.GetInput() == nil {
			continue
		}
		fmt.Printf("%s input_ready=%t revision=%d/%d cleanup_pending=%t\n",
			p.GetName(), p.GetInputReady(), p.GetAppliedRevision(), p.GetDesiredRevision(), p.GetCleanupPending())
		if p.GetInputFault() != "" {
			fmt.Printf("  input: %s\n", p.GetInputFault())
		}
		if p.GetOutputFailure() != "" {
			fmt.Printf("  output: %s\n", p.GetOutputFailure())
		}
	}
}

func printUnrestoredCplanePlugins(unrestored []*v1.UnrestoredCplanePlugin) error {
	fmt.Println()
	fmt.Println("Plugins that could not be restored (state and claims still held):")
	u := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(u, "NAME\tBEHAVIORS\tSINCE\tREASON"); err != nil {
		return err
	}
	for _, p := range unrestored {
		if _, err := fmt.Fprintf(u, "%s\t%s\t%s\t%s\n",
			p.GetName(), formatBehaviors(p.GetEndpointBehaviors()),
			formatSince(p.GetSince().AsTime(), p.GetSince() != nil),
			p.GetReason()); err != nil {
			return err
		}
	}
	if err := u.Flush(); err != nil {
		return err
	}
	return printWaitingDrains(unrestored)
}

// printWaitingDrains lists, under the unrestored plugins, their draining
// local SIDs and the earliest each can end. Each serves its old binding, or
// nothing, until then.
func printWaitingDrains(unrestored []*v1.UnrestoredCplanePlugin) error {
	listed := false
	for _, p := range unrestored {
		listed = listed || len(p.GetWaitingDrains()) > 0
	}
	if !listed {
		return nil
	}
	fmt.Println()
	fmt.Println("Draining local SIDs of those plugins:")
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "PLUGIN\tNAME\tSID\tPHASE\tENDS"); err != nil {
		return err
	}
	for _, p := range unrestored {
		for _, d := range p.GetWaitingDrains() {
			ends := "when the plugin runs or is unregistered"
			if d.GetNotBefore() != nil {
				ends = "not before " + d.GetNotBefore().AsTime().Local().Format(time.RFC3339)
			} else if d.GetPhase() == "held" {
				ends = "no end time known"
			}
			if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.GetName(), d.GetName(), d.GetSid(), d.GetPhase(), ends); err != nil {
				return err
			}
		}
	}
	return w.Flush()
}

func cplanePublications(c *cli.Context) error {
	stream, err := clientsFromContext(c).Plugin.CplanePluginPublications(c.Context, connect.NewRequest(&v1.CplanePluginPublicationsRequest{Name: c.String("name")}))
	if err != nil {
		return err
	}
	defer stream.Close()
	first := true
	for stream.Receive() {
		page := stream.Msg()
		if first {
			if _, err := fmt.Fprintln(c.App.Writer, page.State); err != nil {
				return err
			}
			first = false
		}
		for _, pair := range page.Publications {
			if _, err := fmt.Fprintf(c.App.Writer, "%+q %+q\n", pair.Key, pair.Value); err != nil {
				return err
			}
		}
	}
	return stream.Err()
}
