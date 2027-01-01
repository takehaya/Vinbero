package config

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mcuadros/go-defaults"
	"gopkg.in/yaml.v3"

	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
)

// recognizedFamilyNames / recognizedDirections list the operator-facing
// strings accepted in vinbero.yml. They mirror pkg/bgp.Family and the
// pkg/vrfbgp Direction parser so config stays free of those imports; the
// runtime types remain the source of truth (vrfbgp.Binding.Normalize and
// vrfbgp.ParseDirection re-validate at the runtime boundary).
var (
	recognizedFamilyNames = []string{"vpnv4", "vpnv6", "evpn", "mup_ipv4", "mup_ipv6"}
	recognizedDirections  = []string{"", "import", "export", "both"}
)

// The range of a binding's non-zero endpoint_behavior, mirroring
// vrfbgp.MinClaimedEndpointBehavior / MaxClaimedEndpointBehavior for the same
// reason: vrfbgp.ParseEndpointBehavior re-validates at the runtime boundary.
const (
	minClaimedEndpointBehavior = 0x8000
	maxClaimedEndpointBehavior = 0xFFFE
)

// Validate rejects a typoed family or direction in vinbero.yml so it fails
// fast at Load time rather than silently dropping route targets, and an RD or
// route target the API would refuse: a binding with a route target no route
// can carry still ends default-allow for its family, and so drops every route
// of it. It also
// rejects mixing the legacy ImportRTs / ExportRTs lists with the new
// Families map -- runtime Normalize treats Families as the source of truth
// when both are set, so a YAML that carries both forms would silently
// ignore the legacy side. Forcing one or the other at Load surfaces the
// operator mistake instead of leaking through to a routing oddity.
func (b *VrfBindingConfig) Validate() error {
	return b.ValidateWithOpaque(nil)
}

// ValidateWithOpaque validates b against the built-in families plus any
// operator-declared opaque family names from bgp.global.opaque_families.
func (b *VrfBindingConfig) ValidateWithOpaque(opaqueNames []string) error {
	// bd_id tombstone: the binding no longer carries a bridge domain (it
	// derives from the VRF's bridge facet). The field stays so an old
	// config's bd_id gets this message rather than Load's bare unknown-key
	// error: without either its EVPN routes would fail to install with no
	// hint at the cause. The
	// message also covers the legacy-RT half of the migration: the old
	// "flat import_rts/export_rts + bd_id" form expanded to the evpn
	// family, which flat lists no longer do -- dropping only bd_id would
	// leave an L3VPN-only binding that silently imports no EVPN routes.
	if b.BDID != 0 {
		return fmt.Errorf("vrf binding %q: bd_id was removed; declare the bridge on vrfs.entries[].bridge (the bridge domain derives from the VRF's bridge facet) and declare the EVPN route targets under families.evpn -- the legacy import_rts/export_rts lists now expand to vpnv4+vpnv6 only", b.VRFName)
	}
	if len(b.Families) > 0 && (len(b.ImportRTs) > 0 || len(b.ExportRTs) > 0) {
		return fmt.Errorf("vrf binding %q: families and import_rts/export_rts cannot both be set (the families map is the source of truth at runtime, so the legacy lists would be silently ignored)", b.VRFName)
	}
	if b.EndpointBehavior != 0 && (b.EndpointBehavior < minClaimedEndpointBehavior || b.EndpointBehavior > maxClaimedEndpointBehavior) {
		return fmt.Errorf("vrf binding %q: endpoint_behavior %#x must be 0 (built-in End.DT4/End.DT6) or a plugin's codepoint in %#x-%#x",
			b.VRFName, b.EndpointBehavior, minClaimedEndpointBehavior, maxClaimedEndpointBehavior)
	}
	if b.RD != "" {
		if _, err := vpnid.Parse(b.RD); err != nil {
			return fmt.Errorf("vrf binding %q: rd %w", b.VRFName, err)
		}
	}
	for _, rt := range slices.Concat(b.ImportRTs, b.ExportRTs) {
		if err := vpnid.ValidateRouteTarget(rt); err != nil {
			return fmt.Errorf("vrf binding %q: import_rts/export_rts: route target %w", b.VRFName, err)
		}
	}
	if err := b.validateEVPNRT5(); err != nil {
		return err
	}
	return b.validateFamilies(opaqueNames)
}

func (b *VrfBindingConfig) validateEVPNRT5() error {
	if b.EVPNRT5 == nil {
		return nil
	}
	if b.EndpointBehavior != 0 && b.EVPNRT5.Enabled {
		return fmt.Errorf("vrf binding %q: evpn_rt5.enabled cannot be combined with endpoint_behavior (claimed SID)", b.VRFName)
	}
	if b.EVPNRT5.RouterMAC != "" {
		if hw, err := net.ParseMAC(b.EVPNRT5.RouterMAC); err != nil || len(hw) != 6 {
			return fmt.Errorf("vrf binding %q: evpn_rt5.router_mac %q must be a 48-bit MAC address", b.VRFName, b.EVPNRT5.RouterMAC)
		}
	}
	return nil
}

func (b *VrfBindingConfig) validateFamilies(opaqueNames []string) error {
	for fam, fc := range b.Families {
		if !slices.Contains(recognizedFamilyNames, fam) && !slices.Contains(opaqueNames, fam) {
			return fmt.Errorf("vrf binding %q: unknown family %q (want one of: %s)", b.VRFName, fam, strings.Join(recognizedFamilyNames, ", "))
		}
		for _, rt := range fc.RouteTargets {
			if err := vpnid.ValidateRouteTarget(rt.RT); err != nil {
				return fmt.Errorf("vrf binding %q family %q: rt %w", b.VRFName, fam, err)
			}
			if !slices.Contains(recognizedDirections, strings.ToLower(rt.Direction)) {
				return fmt.Errorf("vrf binding %q family %q rt %q: unknown direction %q (want import/export/both, or empty for both)", b.VRFName, fam, rt.RT, rt.Direction)
			}
		}
	}
	return nil
}

// validateVrfBindings checks each binding and that every one names a VRF of
// its own. The runtime keeps one binding per VRF and a second Bind replaces
// the first, so two entries for one VRF (one for vpnv4 and one for evpn, say)
// would keep only the last one's route targets; an entry without a name is
// refused at boot by vrfbgp.Manager.Bind, and only when BGP is enabled.
func validateVrfBindings(bindings []VrfBindingConfig, opaqueNames []string) error {
	seen := make(map[string]int, len(bindings))
	for i := range bindings {
		b := &bindings[i]
		if b.VRFName == "" {
			return fmt.Errorf("bgp.vrf_bindings[%d]: vrf_name is required", i)
		}
		if first, dup := seen[b.VRFName]; dup {
			return fmt.Errorf("bgp.vrf_bindings[%d]: vrf %q is already bound by bgp.vrf_bindings[%d]; declare every family of a VRF in one binding", i, b.VRFName, first)
		}
		seen[b.VRFName] = i
		if err := b.decodeEndpointBehavior(); err != nil {
			return err
		}
		if err := b.ValidateWithOpaque(opaqueNames); err != nil {
			return err
		}
	}
	return nil
}

// Config is the top-level configuration
type Config struct {
	InternalConfig InternalConfig `yaml:"internal,omitempty"`
	Setting        SettingConfig  `yaml:"settings,omitempty"`
	BGP            BGPConfig      `yaml:"bgp,omitempty"`
	VRFs           VRFsConfig     `yaml:"vrfs,omitempty"`
	Prober         ProberConfig   `yaml:"prober,omitempty"`
	// Original and Configpath are set by Load and LoadFile, not read from
	// the file.
	Original   string `yaml:"-"`
	Configpath string `yaml:"-"`
}

// ProberConfig tunes the SRv6 liveness prober for ECMP path groups. The
// prober needs the BGP applier (--bgp-enabled) and a resolvable encap
// source; enabling it without either logs a warning and stays off.
type ProberConfig struct {
	Enable bool `yaml:"enable,omitempty"`
	// IntervalMs is the per-path probe interval in milliseconds (default
	// 100). A path fails after multiplier consecutive unanswered probes,
	// so detection takes roughly interval_ms * multiplier.
	IntervalMs uint32 `yaml:"interval_ms,omitempty" default:"100"`
	// Multiplier is the loss/recovery hysteresis (default 3).
	Multiplier uint32 `yaml:"multiplier,omitempty" default:"3"`
}

// VRFsConfig configures the VRF objects: each VRF's ingress access-circuit
// membership ({interface, VLAN}), its optional kernel-device facet, and the
// global default-deny policy. A VRF's vrf_id (0 = global/default VRF, the
// underlay) is assigned by the server. default_deny drops (or passes, per
// deny_action) a packet whose AC is unmapped instead of falling into the
// global VRF; enabling it without mapping the underlay/control interfaces to
// a VRF black-holes host-bound BGP/NDP, so map every interface that must
// forward.
type VRFsConfig struct {
	Entries     []VRFConfig `yaml:"entries,omitempty"`
	DefaultDeny bool        `yaml:"default_deny,omitempty"`
	DenyAction  string      `yaml:"deny_action,omitempty"` // "drop" (default) | "pass"
	// policyKeys is set when the file has default_deny or deny_action.
	policyKeys bool
}

// UnmarshalYAML records whether the file states the policy, whatever value
// it gives it.
func (c *VRFsConfig) UnmarshalYAML(n *yaml.Node) error {
	type plain VRFsConfig
	p := plain(*c)
	if err := n.Decode(&p); err != nil {
		return err
	}
	*c = VRFsConfig(p)
	// Decoded again into a map, so a key given through a merge (<<) or an
	// alias, or with an empty value, counts the same as one written in
	// place.
	var keys map[string]any
	if err := n.Decode(&keys); err != nil {
		return err
	}
	_, deny := keys["default_deny"]
	_, action := keys["deny_action"]
	c.policyKeys = deny || action
	return nil
}

// PolicyDeclared reports whether the config owns the global policy: the file
// has default_deny or deny_action, or the values are set. The policy set over
// the API (VrfSetPolicy) is then not saved, and the config's comes back at the
// next start.
func (c VRFsConfig) PolicyDeclared() bool {
	return c.policyKeys || c.DefaultDeny || c.DenyAction != ""
}

// VRFConfig is one VRF: its name, ingress access circuits, the optional
// kernel-device facet and the optional L2 bridge facet. table_id != 0 creates
// (or adopts) the Linux VRF device at boot; members, enable_l3mdev_rule and
// no_unreachable_default require it. The device's table gets an IPv4 and an
// IPv6 unreachable default unless no_unreachable_default is set.
// enable_l3mdev_rule left out keeps the kernel's l3mdev ip rule while the VRF
// has ACs (it is added if missing); true also adds it at boot; false opts
// out, with a warning while the VRF has ACs. bridge creates (or adopts) the Linux bridge as the VRF's bridge domain. Removing an
// entry does NOT delete an already-created device or bridge (config is
// additive; deletion is an explicit `vbctl vrf delete` /
// `vbctl vrf bridge-detach`).
type VRFConfig struct {
	Name                 string           `yaml:"name,omitempty"`
	ACs                  []VRFACConfig    `yaml:"acs,omitempty"`
	TableID              uint32           `yaml:"table_id,omitempty"`
	Members              []string         `yaml:"members,omitempty"`
	EnableL3mdevRule     *bool            `yaml:"enable_l3mdev_rule,omitempty"`
	NoUnreachableDefault bool             `yaml:"no_unreachable_default,omitempty"`
	Bridge               *VRFBridgeConfig `yaml:"bridge,omitempty"`
	IRB                  *VRFIRBConfig    `yaml:"irb,omitempty"`
}

// VRFIRBConfig configures EVPN IRB on a VRF's bridge facet.
type VRFIRBConfig struct {
	L3VRF            string `yaml:"l3_vrf,omitempty"`
	AnycastMAC       string `yaml:"anycast_mac,omitempty"`
	AnycastIPv4      string `yaml:"anycast_ipv4,omitempty"`
	AnycastIPv6      string `yaml:"anycast_ipv6,omitempty"`
	Mode             string `yaml:"mode,omitempty"`
	ArpNdSuppression bool   `yaml:"arp_nd_suppression,omitempty"`
}

// VRFBridgeConfig is a VRF's L2 bridge-domain facet: the Linux bridge device
// End.DT2/DT2M deliver into and the bd_id (1..65535) scoping its FDB. The
// facet is the bridge domain's single source: an EVPN route received under
// the same VRF's bgp.vrf_bindings entry installs into this bd.
type VRFBridgeConfig struct {
	Name    string   `yaml:"name,omitempty"`
	BdID    uint32   `yaml:"bd_id,omitempty"`
	Members []string `yaml:"members,omitempty"`
}

// VRFACConfig is one {interface, VLAN} access circuit of a VRF.
type VRFACConfig struct {
	Interface string `yaml:"interface,omitempty"`
	VLAN      uint16 `yaml:"vlan,omitempty"`
}

// BGPConfig is the optional in-process BGP speaker configuration. The
// speaker runs only when vinberod is started with --bgp-enabled, but Load
// checks the section's keys, peer timers and vrf_bindings either way.
type BGPConfig struct {
	Global            BGPGlobalConfig             `yaml:"global,omitempty"`
	Peers             []BGPPeerConfig             `yaml:"peers,omitempty"`
	PeerGroups        []BGPPeerGroupConfig        `yaml:"peer_groups,omitempty"`
	DynamicNeighbors  []BGPDynamicNeighborConfig  `yaml:"dynamic_neighbors,omitempty"`
	TcpAoKeychains    []BGPTcpAoKeychainConfig    `yaml:"tcp_ao_keychains,omitempty"`
	DefinedSets       []BGPDefinedSetConfig       `yaml:"defined_sets,omitempty"`
	Policies          []BGPRoutePolicyConfig      `yaml:"policies,omitempty"`
	PolicyAssignments []BGPPolicyAssignmentConfig `yaml:"policy_assignments,omitempty"`
	VrfBindings       []VrfBindingConfig          `yaml:"vrf_bindings,omitempty"`
	// Locators are SRv6 locator pools registered at startup, before the BGP
	// session settles. Auto-advertise needs each VRF binding's default_locator
	// to exist when the exporter enables it, which runs before any RPC. The
	// receive applier takes the encapsulation source from source_locator; a
	// route received before that locator exists is written once it is
	// registered, from config or over the LocatorService RPC.
	Locators []LocatorConfig `yaml:"locators,omitempty"`
}

// LocatorConfig declares an SRv6 locator pool statically. It mirrors the
// LocatorService RPC fields so the BGP paths that need a locator at startup
// (auto-advertise) do not depend on an RPC arriving first.
//
// FunctionAutoStart / FunctionAutoEnd bound the functions handed out
// automatically; nil is unset. With both unset the locator takes the default
// of its behavior (locator.DefaultFunctionAutoRange: the LIB band
// 0xE000-0xFDFF for a 16-bit uSID locator, 16-65534 otherwise). 0 and 0
// written out mean no automatic allocation. Otherwise a bound unset or
// written as 0 takes 16 or 65534, as in earlier versions, which read a
// written 0 as unset.
type LocatorConfig struct {
	Name              string  `yaml:"name,omitempty"`
	Prefix            string  `yaml:"prefix,omitempty"`
	BlockLen          uint8   `yaml:"block_len,omitempty"`
	NodeLen           uint8   `yaml:"node_len,omitempty"`
	FunctionLen       uint8   `yaml:"function_len,omitempty"`
	ArgumentLen       uint8   `yaml:"argument_len,omitempty"`
	Behavior          string  `yaml:"behavior,omitempty" default:"classic"`
	FunctionAutoStart *uint32 `yaml:"function_auto_start,omitempty"`
	FunctionAutoEnd   *uint32 `yaml:"function_auto_end,omitempty"`
}

// VrfBindingConfig is a VRF <-> route-target binding applied at startup,
// before the BGP session begins receiving. Configuring it here (rather than
// via VrfBgpBind after boot) avoids a race where an EVPN route arrives before
// its binding exists and is dropped. An EVPN binding's bridge domain comes
// from the same VRF's bridge facet (vrfs.entries[].bridge), which boot seeds
// before the session starts.
type VrfBindingConfig struct {
	VRFName string `yaml:"vrf_name,omitempty"`
	// ImportRTs / ExportRTs are the legacy flat route-target form. New
	// configs should use Families instead; the legacy lists are kept so
	// existing vinbero.yml files keep working unchanged. Normalize expands
	// them into Families per the L3VPN / EVPN rule.
	ImportRTs []string `yaml:"import_rts,omitempty"`
	ExportRTs []string `yaml:"export_rts,omitempty"`
	// RD is the route distinguisher used when auto-advertising this VRF's
	// local prefixes. Required for auto advertise; receive-only bindings may
	// leave it empty.
	RD             string `yaml:"rd,omitempty"`
	DefaultLocator string `yaml:"default_locator,omitempty"`
	// BDID is a tombstone: the binding no longer carries a bridge domain
	// (it derives from the VRF's bridge facet). The field stays in the
	// schema so an old YAML that still sets bd_id fails at boot with a
	// message that says where the bridge domain went.
	BDID uint32 `yaml:"bd_id,omitempty"`
	// Redistribute lists the route protocols whose VRF-local prefixes are
	// auto-advertised as VPNv4/VPNv6 when bgp.global.auto_advertise is on.
	// Recognized values are "connected" (RTPROT_KERNEL) and "static"
	// (RTPROT_STATIC). Routes Vinbero itself installed (RTPROT_BGP) are never
	// redistributed, so a received route is not re-advertised back out, and
	// neither are broadcast, anycast and multicast routes and IPv6 link-local
	// and multicast prefixes (pkg/netlinkwatch).
	Redistribute []string `yaml:"redistribute,omitempty"`
	// MaxPrefixes caps how many prefixes auto-advertise originates for this VRF
	// (0 = unlimited), bounding the blast radius of a VRF-route flood.
	MaxPrefixes uint32 `yaml:"max_prefixes,omitempty"`
	// Families is the rt-afi-safi binding map: an AF name -> its per-family
	// RT policy. Recognized AF keys are "vpnv4" / "vpnv6" / "evpn" /
	// "mup_ipv4" / "mup_ipv6". When empty, the legacy ImportRTs / ExportRTs
	// are expanded into the L3VPN families (vpnv4 + vpnv6); an EVPN policy
	// must be declared here explicitly.
	Families map[string]FamilyConfig `yaml:"families,omitempty"`
	// MupGTP4SourcePrefix enables RFC 9433 §6.6 source-address embedding for
	// MUP GTP4 downlink (T1ST) installs received under this binding's RD:
	// the downlink outer IPv6 source becomes this prefix with the session's
	// UPF IPv4 anchor (the T1ST's IPv4 Source Address, else the endpoint of a
	// same-RD T2ST whose TEID prefix covers the T1ST's) embedded right after the
	// prefix bits, so the peer GW's End.M.GTP4.E can extract it as the GTP-U
	// outer IPv4 source (its v4src_position equals this prefix length). The
	// prefix length must leave room for the 32-bit IPv4 address (<= 96);
	// "::/0" embeds at position 0. Empty keeps the plain locator-derived
	// encap source. Requires rd: a received MUP route resolves its binding
	// (and so this prefix) by RD. Validated at daemon startup via
	// vrfbgp.ParseMUPGTP4SourcePrefix.
	MupGTP4SourcePrefix string `yaml:"mup_gtp4_source_prefix,omitempty"`
	// EndpointBehavior is the SRv6 endpoint behavior codepoint auto-advertise
	// signals for this VRF's local prefixes. 0 (the default) is the built-in
	// End.DT4 / End.DT6 on service SIDs minted from default_locator. A
	// non-zero value (0x8000-0xFFFE) names a codepoint a control-plane plugin
	// claims: the prefixes are advertised with it and the local SID that
	// plugin holds with this VRF as its decap VRF, and nothing is advertised
	// while no such SID exists. default_locator is not needed then. Load
	// sets it from EndpointBehaviorYAML.
	EndpointBehavior EndpointBehaviorCode `yaml:"-"`
	// EndpointBehaviorYAML is endpoint_behavior as the file gives it; Load
	// reads it into EndpointBehavior (decodeEndpointBehavior). The decoder
	// fills a yaml.Node field whatever its tag, after resolving merges (an
	// explicit key wins) and keeping aliases, so a key that is present
	// cannot reach validation as absent.
	EndpointBehaviorYAML yaml.Node `yaml:"endpoint_behavior,omitempty"`
	// EVPNRT5 controls EVPN Route Type 5 (IP Prefix) auto-advertisement for
	// this VRF's local prefixes.
	EVPNRT5 *EVPNRT5Config `yaml:"evpn_rt5,omitempty"`
}

// EVPNRT5Config configures EVPN Route Type 5 (IP Prefix) auto-advertisement
// for a VRF binding in vinbero.yml.
type EVPNRT5Config struct {
	Enabled   bool   `yaml:"enabled,omitempty"`
	UseDT46   bool   `yaml:"use_dt46,omitempty"`
	RouterMAC string `yaml:"router_mac,omitempty"`
}

// EndpointBehaviorCode is a binding's endpoint_behavior.
type EndpointBehaviorCode uint32

// decodeEndpointBehavior reads EndpointBehaviorYAML into EndpointBehavior.
// A binding without the key gets 0, the built-in behavior. A present key
// must hold an integer scalar (decimal, 0x-prefixed or another integer form
// YAML resolves): decoded into a number, a fraction would be truncated into
// another codepoint, and a key with no value (null, ~ or empty) would become
// 0 and the built-in behavior.
func (b *VrfBindingConfig) decodeEndpointBehavior() error {
	n := &b.EndpointBehaviorYAML
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	switch {
	case n.Kind == 0:
		return nil
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		return fmt.Errorf("vrf binding %q: endpoint_behavior has no value; give an integer codepoint (decimal or 0x-prefixed), or leave the key out for the built-in behavior", b.VRFName)
	case n.Kind != yaml.ScalarNode || n.ShortTag() != "!!int":
		return fmt.Errorf("endpoint_behavior %q: want an integer codepoint (decimal or 0x-prefixed)", n.Value)
	}
	var v uint32
	if err := n.Decode(&v); err != nil {
		return fmt.Errorf("endpoint_behavior %q: %w", n.Value, err)
	}
	b.EndpointBehavior = EndpointBehaviorCode(v)
	return nil
}

// FamilyConfig is one address family's policy under a VRF binding.
type FamilyConfig struct {
	RouteTargets []RouteTargetConfig `yaml:"route_targets,omitempty"`
}

// RouteTargetConfig is one route-target entry under a FamilyConfig.
// Direction is one of "import" / "export" / "both"; empty is treated as
// "both" for ergonomics (matches RFC 4364 §4.3 convention).
type RouteTargetConfig struct {
	RT        string `yaml:"rt,omitempty"`
	Direction string `yaml:"direction,omitempty"`
}

// BGPGlobalConfig is the speaker's own BGP identity.
type BGPGlobalConfig struct {
	LocalASN uint32 `yaml:"local_asn,omitempty"`
	RouterID string `yaml:"router_id,omitempty"`
	// ListenPort defaults to -1: the in-process speaker does not bind
	// TCP/179, so it coexists with a host BGP daemon. Set a real port
	// only when vinberod owns BGP on the box.
	ListenPort int32 `yaml:"listen_port,omitempty" default:"-1"`
	// SourceLocator names the locator whose prefix supplies the SRv6
	// encap source address for BGP-driven headend entries (see plan
	// §6-5). Unused until Phase 1d; accepted now so config files are
	// forward-compatible.
	SourceLocator string `yaml:"source_locator,omitempty"`
	// AutoAdvertise turns on the VRF-export driven auto advertise path
	// (pkg/bgp/export): VRF-local prefixes matching a binding's redistribute
	// list are advertised as VPNv4/VPNv6 without an explicit BgpRouteService
	// call. Defaults to false so the operator-explicit path stays the only
	// behavior unless opted in.
	AutoAdvertise bool `yaml:"auto_advertise,omitempty" default:"false"`
	// EVPNAutoAdvertise turns on the EVPN RT2 auto advertise path
	// (pkg/bgp/export.EVPNExporter): a locally-learned bridge MAC in a bound
	// bridge domain is advertised as an EVPN RT2 (MAC/IP) without an explicit
	// BgpRouteService call. Shares NextHop with the L3VPN path. Defaults to false.
	EVPNAutoAdvertise bool `yaml:"evpn_auto_advertise,omitempty" default:"false"`
	// EVPNDFWait overrides the three-second RFC 7432 election wait.
	// Omission and an explicitly invalid zero must remain distinct.
	EVPNDFWait time.Duration `yaml:"evpn_df_wait,omitempty" default:"3s"`
	// NextHop is the BGP next hop the auto-advertise path stamps on routes it
	// originates: this PE's own reachable IPv6 address (its loopback). Required
	// when auto_advertise is on. It must NOT be a locator base -- a locator
	// prefix's subnet-router anycast address is treated as local by a receiving
	// PE, which then fails to forward the SRv6-encapsulated traffic.
	NextHop string `yaml:"next_hop,omitempty"`
	// UnderlayRedistribute lists the route protocols ("connected"/"static")
	// whose main-table IPv6 prefixes are auto-advertised as IPv6 unicast
	// (underlay reachability). Empty = no underlay advertise.
	UnderlayRedistribute []string `yaml:"underlay_redistribute,omitempty"`
	// UnderlayMaxPrefixes caps how many underlay prefixes are advertised
	// (0 = unlimited).
	UnderlayMaxPrefixes uint32 `yaml:"underlay_max_prefixes,omitempty"`
	// SrPolicyMaxPolicies caps how many local (operator-defined) SR Policies the
	// SrPolicyService will hold, bounding both the BGP origination and the
	// sr_policy_map data-plane footprint a flood of CRUD RPCs can reach on the
	// unauthenticated surface (0 = unlimited).
	SrPolicyMaxPolicies uint32 `yaml:"sr_policy_max_policies,omitempty"`
	// MupMaxRoutes caps how many local MUP routes the MupService will originate,
	// bounding SAFI 85 amplification from the unauthenticated surface
	// (0 = unlimited).
	MupMaxRoutes uint32 `yaml:"mup_max_routes,omitempty"`
	// MupDefaultAllow forces every received MUP route through the historical
	// default-allow path, ignoring whether any binding has declared a mup_ipv*
	// family. It is the escape hatch for the asymmetric-expansion edge case
	// (rt-rd-unified-design §7.4): legacy bindings carry no mup_ipv* policy
	// because legacyToFamilies does not synthesize MUP entries, so adopting
	// the new mup_ipv* form on ONE binding would otherwise flip the global
	// filter on and drop every legacy binding's MUP traffic. Setting this
	// true keeps the legacy behavior while operators migrate every binding.
	// Defaults to false (per-binding mup filter when any binding opts in).
	MupDefaultAllow bool `yaml:"mup_default_allow,omitempty" default:"false"`
	// OpaqueFamilies declares plugin-defined MP-BGP (AFI, SAFI) families
	// registered with GoBGP before the speaker starts.
	OpaqueFamilies []BGPOpaqueFamilyConfig `yaml:"opaque_families,omitempty"`
}

// BGPOpaqueFamilyConfig declares one plugin-defined (AFI, SAFI) family in YAML.
type BGPOpaqueFamilyConfig struct {
	Name            string `yaml:"name,omitempty"`
	AFI             uint16 `yaml:"afi,omitempty"`
	SAFI            uint8  `yaml:"safi,omitempty"`
	FixedLen        int    `yaml:"fixed_len,omitempty"`
	HeaderBeforeLen int    `yaml:"header_before_len,omitempty"`
	LengthFieldLen  int    `yaml:"length_field_len,omitempty"`
	KeyBytes        int    `yaml:"key_bytes,omitempty"`
	HasRD           bool   `yaml:"has_rd,omitempty"`
	RDOffset        int    `yaml:"rd_offset,omitempty"`
}

// BGPPeerConfig describes one BGP neighbor.
type BGPPeerConfig struct {
	Neighbor          string `yaml:"neighbor,omitempty"`
	NeighborInterface string `yaml:"neighbor_interface,omitempty"`
	PeerGroup         string `yaml:"peer_group,omitempty"`
	PeerASN           uint32 `yaml:"peer_asn,omitempty"`
	Description       string `yaml:"description,omitempty"`
	LocalAddress      string `yaml:"local_address,omitempty"`
	RemotePort        uint32 `yaml:"remote_port,omitempty"`
	// HoldTimeSec is the Hold Time this end offers in its OPEN, 3..65535
	// (RFC 4271 Section 4.2); 0 or left out is 90.
	HoldTimeSec uint32 `yaml:"hold_time_sec,omitempty" default:"90"`
	// KeepaliveSec is the KEEPALIVE interval while the session's Hold Time
	// is HoldTimeSec, and must be less than it; 0 or left out is a third of
	// HoldTimeSec. When the neighbor offers a shorter Hold Time, gobgp sends
	// KEEPALIVEs at a third of that one instead.
	KeepaliveSec uint32   `yaml:"keepalive_sec,omitempty"`
	Families     []string `yaml:"families,omitempty"` // vpnv4 / vpnv6 / ipv4_unicast / ipv6_unicast / sr_policy_ipv6 / evpn / mup_ipv4 / mup_ipv6 / ls
	// Passive stops this peer from dialing out; it only accepts the
	// neighbor's inbound connection. Set it on exactly one end of each
	// iBGP full-mesh pair: when both ends dial, a connection collision can
	// flap the session or keep the first one from ever coming up. After a
	// restart a passive neighbor's session waits for the neighbor to
	// connect, and under graceful restart (for vpnv4, vpnv6 or
	// ipv6_unicast) some helpers do not connect while they wait for the
	// restarting peer; vinberod warns about such a neighbor at start.
	Passive         bool `yaml:"passive,omitempty"`
	PassiveSet      bool `yaml:"-"`
	AddPathsSet     bool `yaml:"-"`
	EbgpMultihopSet bool `yaml:"-"`
	// ConnectRetrySec is the BGP ConnectRetry timer in seconds. Defaults to
	// 5 (gobgp's own default is 120) so a peer unreachable at startup
	// reconnects within seconds.
	ConnectRetrySec uint32 `yaml:"connect_retry_sec,omitempty" default:"5"`
	// AddPathsReceive negotiates ADD-PATH receive (RFC 7911) with this
	// neighbor, so it may send several paths for one prefix. Set it on a
	// route reflector session: a reflector sends only its best path per
	// prefix by default, which hides the other PEs' paths from ECMP. An
	// iBGP full mesh does not need it, since every PE sends its own path.
	AddPathsReceive bool               `yaml:"add_paths_receive,omitempty"`
	EbgpMultihop    uint32             `yaml:"ebgp_multihop,omitempty"`
	AdminDown       bool               `yaml:"admin_down,omitempty"`
	Auth            *BGPPeerAuthConfig `yaml:"auth,omitempty"`
	Bfd             *BGPPeerBfdConfig  `yaml:"bfd,omitempty"`
}

// UnmarshalYAML records which settings override a peer group, including
// false and 0. Decode the keys through yaml so merges and aliases work too.
func (p *BGPPeerConfig) UnmarshalYAML(n *yaml.Node) error {
	type plain BGPPeerConfig
	if err := n.Decode((*plain)(p)); err != nil {
		return err
	}
	var keys struct {
		Passive         *bool   `yaml:"passive"`
		AddPathsReceive *bool   `yaml:"add_paths_receive"`
		EbgpMultihop    *uint32 `yaml:"ebgp_multihop"`
	}
	if err := n.Decode(&keys); err != nil {
		return err
	}
	p.PassiveSet = keys.Passive != nil
	p.AddPathsSet = keys.AddPathsReceive != nil
	p.EbgpMultihopSet = keys.EbgpMultihop != nil
	return nil
}

// The range of bgp.peers[].hold_time_sec. An OPEN carries a Hold Time of 0
// or 3..65535 in 16 bits (RFC 4271 Section 4.2); the config reads 0 as the
// default of 90, so the range it takes starts at 3.
const (
	MinHoldTimeSec = 3
	MaxHoldTimeSec = 65535
)

// setTimers checks the Hold Time and fills a KEEPALIVE interval left out
// with a third of it, the maximum RFC 4271 Section 4.4 calls reasonable. A
// fixed default would outlast a short Hold Time: the session negotiates this
// end's Hold Time when it is the shorter one, and a neighbor that receives
// no message within it, as on a session with no UPDATE to send, closes the
// session.
func (p *BGPPeerConfig) setTimers() error {
	label := p.Neighbor
	if label == "" {
		label = p.NeighborInterface
	}
	if strings.TrimSpace(p.PeerGroup) != "" {
		if p.HoldTimeSec == 0 {
			if p.KeepaliveSec > 0 {
				return fmt.Errorf("neighbor %s: keepalive_sec %d requires hold_time_sec to be set when peer_group is used", label, p.KeepaliveSec)
			}
			return nil
		}
	}
	if p.HoldTimeSec < MinHoldTimeSec || p.HoldTimeSec > MaxHoldTimeSec {
		return fmt.Errorf("neighbor %s: hold_time_sec %d out of range (%d..%d)", label, p.HoldTimeSec, MinHoldTimeSec, MaxHoldTimeSec)
	}
	if p.KeepaliveSec == 0 {
		p.KeepaliveSec = p.HoldTimeSec / 3
		return nil
	}
	if p.KeepaliveSec >= p.HoldTimeSec {
		return fmt.Errorf("neighbor %s: keepalive_sec %d must be less than hold_time_sec %d (leave it out for a third of the hold time)", label, p.KeepaliveSec, p.HoldTimeSec)
	}
	return nil
}

// BpfConstants returns the set of read-only constants rewritten into every
// BPF object vinbero loads (main data plane and plugin ELFs). The keys
// match `const volatile` names in the C sources.
func (c *Config) BpfConstants() map[string]any {
	v := uint8(0)
	if c.Setting.EnableStats {
		v = 1
	}
	consts := map[string]any{"enable_stats": v}
	// The BUM mode constants are added only when a bridge domain is
	// configured for xdp mode, so a tc-only config sets exactly the
	// constants it did before xdp mode existed (plugins skip names they do
	// not have). They stay set when the host cannot run xdp mode: those
	// BDs then run as BumModeValueTCFallback, which counts its frames.
	if c.Setting.L2.ConfiguresXDP() {
		consts["bum_mode_default"] = c.Setting.L2.DefaultBumMode()
		consts["bum_xdp_enabled"] = uint8(1)
		if c.InternalConfig.BpfOptions.DeviceMode == "driver" {
			consts["bum_xdp_native"] = uint8(1)
		}
	}
	// fib_lookup_tbid defaults to 1 in the program; it is set only when the
	// daemon found the kernel without BPF_FIB_LOOKUP_TBID (or was told to
	// behave as if), so the usual constant set stays as it was.
	if c.InternalConfig.BpfOptions.FibLookupTBIDOff {
		consts["fib_lookup_tbid"] = uint8(0)
	}
	// Likewise fib_lookup_global_auto is 0 in the program and set only for
	// internal.bpf.fib_lookup_global "auto".
	if c.InternalConfig.BpfOptions.FibLookupGlobalAuto {
		consts["fib_lookup_global_auto"] = uint8(1)
	}
	return consts
}

type SettingConfig struct {
	// Decode each record at startup so a malformed one cannot hide later slots.
	EmptyPluginSlots yaml.Node `yaml:"empty_plugin_slots,omitempty"`

	Entries         EntriesConfig       `yaml:"entries,omitempty"`
	EnableStats     bool                `yaml:"enable_stats,omitempty" default:"false"`
	StatePath       string              `yaml:"state_path,omitempty"`                      // Path for resource state file (default: /var/lib/vinbero/state.json)
	FdbAgingSeconds int                 `yaml:"fdb_aging_seconds,omitempty" default:"300"` // FDB entry aging timeout (0=disabled)
	PinMaps         PinMapsConfig       `yaml:"pin_maps,omitempty"`                        // Pin control-state BPF maps under /sys/fs/bpf so they survive a vinberod restart.
	Validate        ValidateConfig      `yaml:"validate,omitempty"`                        // Plugin validator policy knobs.
	CplanePlugins   CplanePluginsConfig `yaml:"cplane_plugins,omitempty"`                  // Where registered control-plane plugins are kept across a restart.
	L2              L2Config            `yaml:"l2,omitempty"`                              // L2VPN data-plane settings (BUM replication mode).
	// GracefulRestart keeps forwarding across a vinberod restart.
	GracefulRestart GracefulRestartConfig `yaml:"graceful_restart,omitempty"`
	// SidHoldTimeSec keeps the address of a removed SID held, for what the
	// SID was installed for, this long: its packets are dropped, and only
	// that installer may install there again (`vinbero sid hold` lists and
	// releases holds). 0, the default, deletes the address at once, and a
	// start with 0 ends the holds an earlier run left. With a hold time, the
	// BGP exporter, EVPN, SidFunctionCreate with a locator_ref and plugin
	// local SIDs allocate around held addresses. A plugin SID is held for its
	// plugin's name, the SID's name and its decap VRF, not for the plugin's
	// module: a plugin registered again under the same name takes it back.
	// A hold lasts through a restart only with pin_maps: the held keys are
	// in the pinned maps, and without them a restart ends every hold.
	SidHoldTimeSec uint32 `yaml:"sid_hold_time_sec,omitempty" default:"0"`
}

// MaxSidHoldTimeSec bounds settings.sid_hold_time_sec (one day).
const MaxSidHoldTimeSec = 86400

// CplanePluginsConfig governs whether registered control-plane plugins
// survive a daemon restart.
//
// It is on by default, unlike the map pinning above, because a plugin is
// not state an external controller can re-push: the plugin IS the
// controller, and the reason to load one is that the logic lives in the
// daemon. Meanwhile the state a plugin writes does outlive the process
// whenever maps are pinned, so a daemon that forgot its plugins would come
// back holding entries under an owner that no longer exists.
//
// Set enabled to false to keep the other model, where something outside
// re-registers every plugin after a restart.
type CplanePluginsConfig struct {
	SRPolicyPool int `yaml:"sr_policy_pool,omitempty"`
	// NativeEnabled permits trusted statically linked controllers without WASM
	// isolation; false disables them.
	NativeEnabled bool   `yaml:"native_enabled,omitempty" default:"true"`
	Enabled       bool   `yaml:"enabled,omitempty" default:"true"`
	Path          string `yaml:"path,omitempty" default:"/var/lib/vinbero/cplane-plugins"`
	// Quotas bound what any one plugin may hold. Zero fields take the
	// defaults, which are generous next to an ordinary plugin and small
	// next to what a runaway one costs.
	Quotas CplanePluginQuotas `yaml:"quotas,omitempty"`
	// Limits bound what any one plugin may cost to run. Zero fields take
	// the defaults.
	Limits CplanePluginLimits `yaml:"limits,omitempty"`
}

// CplanePluginQuotas is how much state one plugin may hold.
type CplanePluginQuotas struct {
	MaxMapEntries         int `yaml:"max_map_entries,omitempty"`
	MaxPublications       int `yaml:"max_publications,omitempty"`
	MaxSRPolicyCandidates int `yaml:"max_sr_policy_candidates,omitempty"`
	// MaxHeadendEntries counts v4 and v6 together. Negative means
	// unbounded, which is a deliberate escape hatch rather than a value
	// anyone should reach for.
	MaxHeadendEntries int `yaml:"max_headend_entries,omitempty"`
	MaxECMPGroups     int `yaml:"max_ecmp_groups,omitempty"`
	MaxProbeTargets   int `yaml:"max_probe_targets,omitempty"`
	// MaxAdvertisedRoutes is the quota that reaches other routers: a
	// plugin advertising without bound spends its peers' memory too.
	MaxAdvertisedRoutes int `yaml:"max_advertised_routes,omitempty"`
	// MaxLocalSIDs bounds what one plugin takes from a locator, which is
	// finite and shared with vinbero's own allocations.
	MaxLocalSIDs    int `yaml:"max_local_sids,omitempty"`
	MaxObservedKeys int `yaml:"max_observed_keys,omitempty"`
}

// CplanePluginLimits is what one plugin may cost to run.
type CplanePluginLimits struct {
	// MaxModuleBytes caps the size of a module the daemon will load.
	MaxModuleBytes int `yaml:"max_module_bytes,omitempty"`
	// MaxMemoryPages caps the guest's linear memory, in 64 KiB pages.
	MaxMemoryPages uint32 `yaml:"max_memory_pages,omitempty"`
	// CallTimeoutMs bounds a single call into the guest. Exceeding it
	// costs the instance, not just the call: wazero cannot preempt, so the
	// only way to stop a running guest is to close the module.
	CallTimeoutMs int64 `yaml:"call_timeout_ms,omitempty"`
	// MaxBufferBytes caps one event batch or reply crossing the boundary.
	MaxBufferBytes int `yaml:"max_buffer_bytes,omitempty"`
}

// MaxMemoryPages is the WebAssembly maximum, 65,536 pages of 64 KiB (4 GiB).
const MaxMemoryPages = 65536

// Validate refuses limits no plugin can run under, at load rather than at
// every registration that would inherit them.
func (l CplanePluginLimits) Validate() error {
	if l.MaxMemoryPages > MaxMemoryPages {
		return fmt.Errorf("settings.cplane_plugins.limits.max_memory_pages %d exceeds the WebAssembly maximum of %d pages", l.MaxMemoryPages, MaxMemoryPages)
	}
	return nil
}

// ValidateConfig knobs the plugin validator enforces on the server side.
// CLI `plugin validate` always runs in shift-left enforce regardless of
// these values — they only adjust the behaviour of `PluginRegister`.
type ValidateConfig struct {
	// RoEnforce controls how PluginRegister handles writes to shared read-only
	// maps. PluginRegister always rejects detected writes to integrity maps.
	// For writes to other read-only maps, "enforce" rejects registration and
	// "warn" (the default, also used for "") logs a warning and continues.
	// The kernel still enforces BPF_F_RDONLY_PROG at load time.
	RoEnforce string `yaml:"ro_enforce,omitempty" default:"warn"`
}

// PinMapsConfig toggles pinning for the daemon's control-state BPF maps
// (sid_function_map, sid_aux_map, headend_*_map, fdb_map, bd_peer_map,
// bd_peer_reverse_map, dx2v_map). Ephemeral maps (stats, slot_stats,
// scratch, tailcall_ctx, PROG_ARRAY) are never pinned: their values
// either reset naturally at restart or hold program FDs that can't
// survive a new process.
type PinMapsConfig struct {
	Enabled bool   `yaml:"enabled,omitempty" default:"false"`
	Path    string `yaml:"path,omitempty" default:"/sys/fs/bpf/vinbero"`
}

// EntriesConfig holds the capacity settings for each entry type
type EntriesConfig struct {
	SidFunction EntryCapacityConfig `yaml:"sid_function,omitempty"`
	Headendv4   EntryCapacityConfig `yaml:"headendv4,omitempty"`
	Headendv6   EntryCapacityConfig `yaml:"headendv6,omitempty"`
	// LocalPrefix sizes local_prefix_v4_map and local_prefix_v6_map, each:
	// the connected prefixes and own addresses of the VRFs, which vinberod
	// writes there. 0 keeps the built-in 16384.
	LocalPrefix LocalPrefixCapacityConfig `yaml:"local_prefix,omitempty"`
	HeadendL2   EntryCapacityConfig       `yaml:"headend_l2,omitempty"`
	Fdb         EntryCapacityConfig       `yaml:"fdb,omitempty"`
	BdPeer      EntryCapacityConfig       `yaml:"bd_peer,omitempty"`
	VlanTable   EntryCapacityConfig       `yaml:"vlan_table,omitempty"`
	SrPolicy    EntryCapacityConfig       `yaml:"sr_policy,omitempty"`
	// EcmpGroup sizes the ECMP group tables: ecmp_group_map / owner / live
	// get this capacity directly, ecmp_path_map gets capacity x 8 (one slot
	// per possible path).
	EcmpGroup EntryCapacityConfig `yaml:"ecmp_group,omitempty"`
	// ServiceIngress sizes the service-programming proxy tables: both the
	// IFACE-IN return map (service_ingress_map) and the End.AD dynamic
	// cache (ad_cache_map) are keyed by the proxy attachment circuit.
	ServiceIngress EntryCapacityConfig `yaml:"service_ingress,omitempty"`
	// MaxSegments is read and has no effect: a segment list holds at most
	// bpf.MaxSegments (10) segments, fixed when the data plane is built.
	// vinberod warns when it is set to another value.
	MaxSegments int `yaml:"max_segments,omitempty" default:"10"`
}

// LocalPrefixCapacityConfig sets the limit for each local prefix trie.
type LocalPrefixCapacityConfig struct {
	Capacity int `yaml:"capacity,omitempty" default:"16384"`
}

// EntryCapacityConfig holds capacity setting for a single entry type
type EntryCapacityConfig struct {
	Capacity int `yaml:"capacity,omitempty" default:"1024"`
}

// LoadFile parses the given YAML file into a Config.
func LoadFile(filename string) (*Config, error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	cfg, err := Load(string(content))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filename, err)
	}
	cfg.Configpath = filename
	return cfg, nil
}

// Load parses the YAML input s into a Config. What the decoder would drop
// without a word, such as a misspelled key, is refused (see checkDocument).
func Load(s string) (*Config, error) {
	cfg := Config{}
	defaults.SetDefaults(&cfg)

	doc, err := parseDocument(s)
	if err != nil {
		return nil, err
	}
	if err := checkDocument(doc); err != nil {
		return nil, err
	}
	if err := doc.Decode(&cfg); err != nil {
		return nil, err
	}
	// An omitted wait kept the default above. Only the file can distinguish
	// an explicit zero from an unset field in a programmatic Config.
	if cfg.BGP.Global.EVPNDFWait <= 0 {
		return nil, fmt.Errorf("bgp.global.evpn_df_wait must be a positive duration")
	}
	// bgp.peers[] elements do not exist during the pre-unmarshal
	// SetDefaults call, so their `default:` tags need a targeted second
	// pass. This is scoped to each peer element on purpose: a blanket
	// SetDefaults(&cfg) here would re-stamp every zero-valued field in
	// the whole config and clobber values a user set to zero
	// deliberately (e.g. settings.fdb_aging_seconds: 0 means "disabled").
	for i := range cfg.BGP.Peers {
		if strings.TrimSpace(cfg.BGP.Peers[i].PeerGroup) == "" {
			defaults.SetDefaults(&cfg.BGP.Peers[i])
		}
		if err := cfg.BGP.Peers[i].setTimers(); err != nil {
			return nil, fmt.Errorf("bgp.peers[%d]: %w", i, err)
		}
	}
	for i := range cfg.BGP.PeerGroups {
		defaults.SetDefaults(&cfg.BGP.PeerGroups[i])
		if err := cfg.BGP.PeerGroups[i].setTimers(); err != nil {
			return nil, fmt.Errorf("bgp.peer_groups[%d]: %w", i, err)
		}
	}
	for i := range cfg.BGP.Locators {
		defaults.SetDefaults(&cfg.BGP.Locators[i])
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.Original = s
	return &cfg, nil
}

// Validate checks cross-field invariants on a loaded or programmatically
// constructed Config without touching external secret files or kernel state.
func (c *Config) Validate() error {
	rdOpaqueNames := make([]string, 0, len(c.BGP.Global.OpaqueFamilies))
	allOpaqueNames := make([]string, 0, len(c.BGP.Global.OpaqueFamilies))
	for _, f := range c.BGP.Global.OpaqueFamilies {
		if f.Name == "" {
			continue
		}
		allOpaqueNames = append(allOpaqueNames, f.Name)
		if f.HasRD {
			rdOpaqueNames = append(rdOpaqueNames, f.Name)
		}
	}
	if err := validateVrfBindings(c.BGP.VrfBindings, rdOpaqueNames); err != nil {
		return err
	}
	if err := validateLocators(c.BGP.Locators); err != nil {
		return err
	}
	if err := c.BGP.ValidatePeersAndAuth(); err != nil {
		return err
	}
	if err := c.BGP.ValidatePeerGroupsAndDynamic(); err != nil {
		return err
	}
	if err := c.BGP.ValidatePolicies(allOpaqueNames); err != nil {
		return err
	}
	if err := c.Setting.L2.Validate(c.InternalConfig.BpfOptions.DeviceMode); err != nil {
		return err
	}
	if err := c.Setting.GracefulRestart.ValidateWithOpaque(c.Setting.PinMaps, allOpaqueNames); err != nil {
		return err
	}
	if c.Setting.SidHoldTimeSec > MaxSidHoldTimeSec {
		return fmt.Errorf("settings.sid_hold_time_sec %d out of range (0..%d)", c.Setting.SidHoldTimeSec, MaxSidHoldTimeSec)
	}
	if n := c.Setting.CplanePlugins.SRPolicyPool; n < 0 || n > 1024 {
		return fmt.Errorf("settings.cplane_plugins.sr_policy_pool must be in 0..1024")
	}
	if err := c.Setting.CplanePlugins.Limits.Validate(); err != nil {
		return err
	}
	return c.VRFs.Validate()
}

func validateLocators(locs []LocatorConfig) error {
	for i, lc := range locs {
		switch lc.Behavior {
		case "", "classic", "usid", "replace_csid", "replace-csid":
		default:
			return fmt.Errorf("bgp.locators[%d] (%q): unknown behavior %q (want classic|usid|replace_csid)",
				i, lc.Name, lc.Behavior)
		}
	}
	return nil
}

func FileExists(filename string) bool {
	_, err := os.Stat(filename)
	return err == nil
}
