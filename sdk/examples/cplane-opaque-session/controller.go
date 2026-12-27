package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/jsonconfig"
)

const (
	opaqueNLRILen = 12
	auxHeaderLen  = 4
	auxSchemaVer  = 2
	// maxSessionArgs is how many arguments fit plugin_raw after the header
	// (OPAQUE_SESSION_MAX_ARGS in plugin-opaque-session).
	maxSessionArgs = 63
	sidArgBits     = 32
	// sidArgOffset is the bit where the endpoint reads the argument: it
	// compares the third 32-bit word of the destination address
	// (plugin-opaque-session).
	sidArgOffset       = 64
	maxGroupsPerCommit = 256
)

// SessionSpec describes one local customer prefix advertised over the custom
// opaque BGP family together with its 32-bit SRv6 SID argument.
type SessionSpec struct {
	Prefix     string `json:"prefix"`
	SessionArg uint32 `json:"session_arg"`
	parsed     netip.Prefix
}

// Config is the operator JSON payload for the bidirectional custom opaque BGP
// session controller.
type Config struct {
	SchemaVersion    int           `json:"schema_version"`
	Family           string        `json:"family"`
	Behavior         uint32        `json:"behavior"`
	Locator          string        `json:"locator"`
	Slot             uint32        `json:"slot"`
	LocalSIDName     string        `json:"local_sid_name"`
	DecapVRF         string        `json:"decap_vrf"`
	HeadendVRF       string        `json:"headend_vrf"`
	HeadendSrc       string        `json:"headend_src"`
	NextHop          string        `json:"next_hop"`
	MinVer           uint8         `json:"min_ver"`
	MaxVer           uint8         `json:"max_ver"`
	InitialAgreedVer uint8         `json:"initial_agreed_ver,omitempty"`
	PrevSessionArg   uint32        `json:"prev_session_arg,omitempty"`
	InputContext     string        `json:"input_context,omitempty"`
	LocalSessions    []SessionSpec `json:"local_sessions"`
	ReceivePrefixes  []string      `json:"receive_prefixes"`

	receive []netip.Prefix
	clipped []string
	// unknown names the configuration keys encoding/json ignored.
	unknown []string
	invalid []string // malformed prefixes excluded from both sets
	// receives is whether received sessions are installed as headends,
	// advertises whether the local sessions are advertised.
	receives, advertises, allocates bool
	groups, canHeadend              bool
	// args are the session arguments the endpoint accepts: each distinct
	// session_arg in order, then prev_session_arg, at most maxSessionArgs.
	// unaccepted are the ones that did not fit.
	args       []uint32
	unaccepted []uint32
}

// OpaqueSessionNLRI is the 12-byte wire schema carried in the custom (AFI, SAFI)
// opaque NLRI. Bytes 0..4 (IPv4 prefix + prefix length) form the key when key_bytes is 5.
type OpaqueSessionNLRI struct {
	Prefix     netip.Prefix
	MinVer     uint8
	MaxVer     uint8
	SessionArg uint32
	Flags      uint8
}

// EncodeOpaqueSessionNLRI encodes n into the 12-byte wire format.
func EncodeOpaqueSessionNLRI(n OpaqueSessionNLRI) ([]byte, error) {
	if !n.Prefix.IsValid() || !n.Prefix.Addr().Is4() {
		return nil, fmt.Errorf("opaque session prefix %q must be IPv4", n.Prefix)
	}
	masked := n.Prefix.Masked()
	out := make([]byte, opaqueNLRILen)
	addr4 := masked.Addr().As4()
	copy(out[0:4], addr4[:])
	out[4] = byte(masked.Bits())
	out[5] = n.MinVer
	out[6] = n.MaxVer
	binary.BigEndian.PutUint32(out[7:11], n.SessionArg)
	out[11] = n.Flags
	return out, nil
}

// DecodeOpaqueSessionNLRI decodes a 12-byte wire NLRI.
func DecodeOpaqueSessionNLRI(raw []byte) (OpaqueSessionNLRI, error) {
	if len(raw) != opaqueNLRILen {
		return OpaqueSessionNLRI{}, fmt.Errorf("opaque session NLRI length %d, want %d", len(raw), opaqueNLRILen)
	}
	bits := int(raw[4])
	if bits < 0 || bits > 32 {
		return OpaqueSessionNLRI{}, fmt.Errorf("invalid IPv4 prefix length %d", bits)
	}
	addr := netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
	return OpaqueSessionNLRI{
		Prefix:     netip.PrefixFrom(addr, bits).Masked(),
		MinVer:     raw[5],
		MaxVer:     raw[6],
		SessionArg: binary.BigEndian.Uint32(raw[7:11]),
		Flags:      raw[11],
	}, nil
}

// EncodeAux encodes the plugin_opaque_session_aux struct shared with the XDP
// endpoint plugin: a 4-byte header with the argument count, then each accepted
// argument as a network-order __be32. One SID serves every local session, so
// the endpoint accepts any of the listed arguments. Arguments past
// maxSessionArgs are left out.
func EncodeAux(minVer, agreedVer uint8, args []uint32) []byte {
	args = args[:min(len(args), maxSessionArgs)]
	out := make([]byte, auxHeaderLen+4*len(args))
	out[0] = auxSchemaVer
	out[1] = minVer
	out[2] = agreedVer
	out[3] = byte(len(args))
	for i, arg := range args {
		binary.BigEndian.PutUint32(out[auxHeaderLen+4*i:], arg)
	}
	return out
}

// NegotiateVersion computes the symmetric, monotonic agreement between two peers.
// Returns (0, false) when the supported ranges do not overlap (fail-closed).
func NegotiateVersion(localMin, localMax, peerMin, peerMax uint8) (uint8, bool) {
	agreed := localMax
	if peerMax < agreed {
		agreed = peerMax
	}
	if agreed == 0 || agreed < localMin || agreed < peerMin {
		return 0, false
	}
	return agreed, true
}

func parseConfig(raw []byte, grants cplane.Grants) (Config, error) {
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("opaque-session config: %w", err)
	}
	cfg.unknown = jsonconfig.UnknownKeys(raw, &cfg)
	if cfg.SchemaVersion != 1 {
		return Config{}, fmt.Errorf("opaque-session config: unsupported schema_version %d", cfg.SchemaVersion)
	}
	if cfg.Family == "" {
		return Config{}, errors.New("opaque-session config: family is required")
	}
	if cfg.LocalSIDName == "" {
		cfg.LocalSIDName = "opaque-session"
	}
	if cfg.MinVer == 0 || cfg.MaxVer < cfg.MinVer {
		return Config{}, fmt.Errorf("opaque-session config: invalid version range [%d, %d]", cfg.MinVer, cfg.MaxVer)
	}
	if cfg.InitialAgreedVer != 0 && (cfg.InitialAgreedVer < cfg.MinVer || cfg.InitialAgreedVer > cfg.MaxVer) {
		return Config{}, fmt.Errorf("opaque-session config: initial_agreed_ver %d outside [%d, %d]",
			cfg.InitialAgreedVer, cfg.MinVer, cfg.MaxVer)
	}
	parseSessionSpecs(&cfg, grants.HeadendPrefixes)
	cfg.canHeadend = granted(grants, cplane.CapabilityHeadend)
	cfg.receives = len(cfg.receive) > 0 && cfg.canHeadend
	cfg.advertises = len(cfg.LocalSessions) > 0 && granted(grants, cplane.CapabilityAdvertise)
	cfg.allocates = granted(grants, cplane.CapabilityLocalSID) && cfg.Locator != "" && cfg.Slot != 0
	cfg.groups = cfg.InputContext != ""
	cfg.args, cfg.unaccepted = acceptedArgs(cfg.LocalSessions, cfg.PrevSessionArg)
	return cfg, nil
}

// granted reports whether the registration grants a capability; a host
// that does not say grants every one.
func granted(g cplane.Grants, capability string) bool {
	return len(g.Capabilities) == 0 || slices.Contains(g.Capabilities, capability)
}

// Keep the working direction and declare the other set empty. Even with
// headends disabled, peer routes still negotiate the local SID's version.
func (cfg *Config) checkDirections(g cplane.Grants, inputErr error, log func(cplane.LogLevel, string)) error {
	rx := inputErr
	if cfg.receives && rx == nil {
		rx = checkReceive(*cfg, g)
	}
	var tx error
	if !cfg.allocates && (cfg.advertises || !cfg.receives) {
		tx = errors.New("opaque-session config: local SID requires locator, slot and the local_sid grant")
	} else if cfg.advertises {
		tx = checkAdvertise(*cfg, g, log)
	}
	if (!cfg.receives || rx != nil) && (!cfg.advertises || tx != nil) {
		if len(cfg.invalid) > 0 {
			return errors.Join(rx, tx, errors.New(someOf(cfg.invalid)))
		}
		return errors.Join(rx, tx)
	}
	if len(cfg.invalid) > 0 {
		log(cplane.LogWarn, "ignoring invalid prefixes: "+someOf(cfg.invalid))
	}
	if rx != nil {
		log(cplane.LogWarn, "headends disabled: "+rx.Error())
		cfg.receives = false
	}
	if tx != nil {
		log(cplane.LogWarn, "advertisements disabled: "+tx.Error())
		cfg.advertises = false
	}
	return nil
}

// checkReceive checks what goes into every headend entry. The host takes
// only an IPv6 node address as its source (empty lends the daemon's encap
// source), and only the global VRF or a granted one; a registration that
// names no VRFs grants none, so every other VRF is refused.
func checkReceive(cfg Config, g cplane.Grants) error {
	if cfg.HeadendSrc != "" {
		src, err := netip.ParseAddr(cfg.HeadendSrc)
		if err != nil || !src.Is6() || src.Is4In6() || src.Zone() != "" || !src.IsGlobalUnicast() {
			return fmt.Errorf("opaque-session config: headend_src %q must be a global unicast IPv6 address", cfg.HeadendSrc)
		}
	}
	if cfg.HeadendVRF == "" || cfg.HeadendVRF == "global" {
		return nil
	}
	if len(g.VRFs) == 0 {
		return fmt.Errorf("opaque-session config: headend_vrf %s is set, but the registration grants no VRFs", cfg.HeadendVRF)
	}
	if !slices.Contains(g.VRFs, cfg.HeadendVRF) {
		return fmt.Errorf("opaque-session config: headend_vrf %s is outside the registration's VRFs (%s)", cfg.HeadendVRF, strings.Join(g.VRFs, ", "))
	}
	return nil
}

// Only the host knows how many bytes the family uses as its route key.
func checkAdvertise(cfg Config, g cplane.Grants, log func(cplane.LogLevel, string)) error {
	if cfg.NextHop == "" {
		return errors.New("opaque-session config: next_hop is required to advertise local_sessions")
	}
	if _, err := netip.ParseAddr(cfg.NextHop); err != nil {
		return fmt.Errorf("opaque-session config: next_hop %q is not an IP address", cfg.NextHop)
	}
	if cfg.Behavior != 0 && !slices.Contains(g.Behaviors, cfg.Behavior) {
		return fmt.Errorf("opaque-session config: behavior 0x%04X is advertised but not claimed by the registration, "+
			"and the host advertises only a claimed behavior: register with --behavior 0x%04X", cfg.Behavior, cfg.Behavior)
	}
	counts := make(map[netip.Prefix]int, len(cfg.LocalSessions))
	for _, s := range cfg.LocalSessions {
		counts[s.parsed]++
		if counts[s.parsed] == 2 {
			log(cplane.LogWarn, fmt.Sprintf("opaque-session: sessions for %s are one route if the family key ends at the prefix", s.parsed))
		}
	}
	return nil
}

// acceptedArgs lists each distinct session argument in configuration order,
// then prev (zero means none), and splits off what does not fit the aux.
func acceptedArgs(sessions []SessionSpec, prev uint32) (args, unaccepted []uint32) {
	seen := make(map[uint32]struct{}, len(sessions)+1)
	add := func(arg uint32) {
		if _, dup := seen[arg]; dup {
			return
		}
		seen[arg] = struct{}{}
		args = append(args, arg)
	}
	for _, s := range sessions {
		add(s.SessionArg)
	}
	if prev != 0 {
		add(prev)
	}
	if len(args) > maxSessionArgs {
		return args[:maxSessionArgs], args[maxSessionArgs:]
	}
	return args, nil
}

// parseSessionSpecs parses the local sessions and the receive prefixes. The
// receive prefixes default to the granted IPv4 headend prefixes and are
// clipped to them: the host refuses a whole headend set when one entry falls
// outside them, so one peer session outside them would otherwise stop every
// headend update.
func parseSessionSpecs(cfg *Config, granted []netip.Prefix) {
	keptSessions := cfg.LocalSessions[:0]
	for _, session := range cfg.LocalSessions {
		p, err := netip.ParsePrefix(session.Prefix)
		if err != nil || !p.Addr().Is4() {
			cfg.invalid = append(cfg.invalid, fmt.Sprintf("opaque-session config: invalid local session prefix %.80q", session.Prefix))
			continue
		}
		session.parsed = p.Masked()
		keptSessions = append(keptSessions, session)
	}
	cfg.LocalSessions = keptSessions
	if len(cfg.ReceivePrefixes) == 0 {
		for _, g := range granted {
			if g.Addr().Is4() {
				cfg.receive = append(cfg.receive, g.Masked())
			}
		}
		return
	}
	for _, s := range cfg.ReceivePrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			cfg.invalid = append(cfg.invalid, fmt.Sprintf("opaque-session config: invalid receive prefix %.80q", s))
			continue
		}
		kept, whole := clipToScope(p.Masked(), granted)
		cfg.receive = append(cfg.receive, kept...)
		if !whole {
			cfg.clipped = append(cfg.clipped, describeClip(p.Masked(), kept))
		}
	}
}

// maxLogged bounds how many items one warning names. The host refuses a log
// line longer than 4096 bytes, which would hide the warning altogether.
const maxLogged = 8

// someOf joins up to maxLogged items and says how many more there are.
func someOf(items []string) string {
	if len(items) <= maxLogged {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:maxLogged], ", "), len(items)-maxLogged)
}

// describeClip says what clipping kept of a configured receive prefix.
func describeClip(p netip.Prefix, kept []netip.Prefix) string {
	if len(kept) == 0 {
		return p.String() + " dropped"
	}
	return fmt.Sprintf("%s narrowed to %d granted prefixes", p, len(kept))
}

// clipToScope returns the part of p inside the granted headend prefixes, and
// whether that is all of p.
func clipToScope(p netip.Prefix, granted []netip.Prefix) ([]netip.Prefix, bool) {
	var kept []netip.Prefix
	for _, g := range granted {
		g = g.Masked()
		switch {
		case !g.Addr().Is4():
		case g.Bits() <= p.Bits() && g.Contains(p.Addr()):
			return []netip.Prefix{p}, true
		case p.Bits() < g.Bits() && p.Contains(g.Addr()):
			kept = append(kept, g)
		}
	}
	return kept, false
}

func (c Config) allowsReceive(p netip.Prefix) bool {
	for _, allowed := range c.receive {
		if allowed.Contains(p.Addr()) && p.Bits() >= allowed.Bits() {
			return true
		}
	}
	return false
}

type evaluatedRoute struct {
	entry   cplane.HeadendEntry
	source  uint64
	agreed  uint8
	matched bool
	// noEntry is a matched route whose SID, with the argument written
	// in, cannot name a node: it counts for the agreed version, but its
	// entry would make the host refuse the whole headend set.
	noEntry bool
}

// Controller drives bidirectional cooperative negotiation over a custom opaque
// BGP family paired with a parameterized SRv6 Local SID and XDP endpoint plugin.
type Controller struct {
	cfg           Config
	client        *cplane.Client
	log           func(cplane.LogLevel, string)
	view          *cplane.OpaqueRouteView
	localSID      string
	sidStructure  cplane.SIDStructure
	sessions      []SessionSpec // sessions to advertise with this SID
	agreedVer     uint8
	advDirty      bool
	dirtyPrefixes map[string]struct{}
	restating     bool
	inputWait     bool
	sawPeerRoutes bool
	redeclareAdv  bool

	// A declaration that failed stays owed and is declared again at the
	// next Tick, until the host applies it: the local SID with the aux of
	// wantAgreed (sidOwed), and without an input context the headend set
	// (headendOwed). The local SID is also declared again until its first
	// allocation event arrives (awaitSID), so an event the host could not
	// queue is not lost for good. An advertisement or headend set the host
	// refuses to open is not retried at Tick: the host does that for a
	// capability not granted, or for advertisements the daemon cannot
	// originate.
	wantAgreed  uint8
	sidOwed     bool
	awaitSID    bool
	headendOwed bool
	failing     declKind
}

// declKind names one kind of declaration, to say its failure once.
type declKind uint8

const (
	declLocalSID declKind = 1 << iota
	declAdvertise
	declHeadend
)

// NewFromConfigure starts the controller from the bytes the host passes to
// configure: raw JSON without an input policy, or an input-policy envelope
// (tag byte 0x08) whose payload is the JSON configuration. grants reads what
// the registration granted (guest.Grants in WASM).
func NewFromConfigure(data []byte, features func() uint64, grants func() (cplane.Grants, error),
	client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	var input *cplane.InputConfig
	if len(data) > 0 && data[0] == 0x08 {
		var feat uint64
		if features != nil {
			feat = features()
		}
		decoded, err := cplane.DecodeInputConfig(data, feat)
		if err != nil {
			return nil, err
		}
		input = &decoded
		data = input.Payload
	}
	g, err := grants()
	if err != nil {
		return nil, fmt.Errorf("opaque-session grants: %w", err)
	}
	cfg, err := parseConfig(data, g)
	if err != nil {
		return nil, err
	}
	cfg.groups = input != nil
	return start(cfg, g, checkInput(cfg, input), client, log)
}

// checkInput refuses an input_context the registration cannot serve, in a
// configuration that receives. Under an input policy the host refuses a
// plain headend set, so the received sessions go into groups of an input
// context the policy names, with a source address of their own: the host
// lends its encap source only outside a policy. Without a policy the host
// refuses groups, so input_context would leave every received session out.
func checkInput(cfg Config, input *cplane.InputConfig) error {
	if !cfg.receives {
		return nil
	}
	if input == nil {
		if cfg.InputContext != "" {
			return fmt.Errorf("opaque-session config: input_context %q needs an input policy; register with --input-policy or drop input_context", cfg.InputContext)
		}
		return nil
	}
	if cfg.InputContext == "" {
		return errors.New("opaque-session config: input_context is required under an input policy; the host installs no other headend set")
	}
	if !slices.ContainsFunc(input.Contexts, func(c cplane.InputContext) bool { return c.Name == cfg.InputContext }) {
		names := make([]string, len(input.Contexts))
		for i, c := range input.Contexts {
			names[i] = c.Name
		}
		return fmt.Errorf("opaque-session config: input_context %q is not a context of the input policy (%s)", cfg.InputContext, strings.Join(names, ", "))
	}
	if cfg.HeadendSrc == "" {
		return errors.New("opaque-session config: headend_src is required under an input policy; the host lends its encap source only outside one")
	}
	return nil
}

// NewController validates config against grants, declares the parameterized
// Local SID, and returns a ready Controller. It does not know whether the
// registration has an input policy; NewFromConfigure checks input_context
// against it too.
func NewController(raw []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	cfg, err := parseConfig(raw, grants)
	if err != nil {
		return nil, err
	}
	return start(cfg, grants, nil, client, log)
}

// start warns about what the configuration leaves out, declares the
// parameterized Local SID, and returns a ready Controller.
func start(cfg Config, g cplane.Grants, inputErr error, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	if err := cfg.checkDirections(g, inputErr, log); err != nil {
		return nil, err
	}
	if len(cfg.unknown) > 0 {
		log(cplane.LogWarn, "opaque-session config: ignoring unknown keys: "+someOf(cfg.unknown))
	}
	if len(cfg.clipped) > 0 {
		log(cplane.LogWarn, "opaque-session receive prefixes outside the granted headend prefixes: "+someOf(cfg.clipped))
	}
	if len(cfg.unaccepted) > 0 {
		left := make([]string, len(cfg.unaccepted))
		for i, arg := range cfg.unaccepted {
			left[i] = strconv.FormatUint(uint64(arg), 10)
		}
		log(cplane.LogWarn, fmt.Sprintf("opaque-session the endpoint accepts at most %d session arguments; aux omits %s",
			maxSessionArgs, someOf(left)))
	}
	c := &Controller{
		cfg:           cfg,
		client:        client,
		log:           log,
		view:          cplane.NewOpaqueRouteView(),
		dirtyPrefixes: make(map[string]struct{}),
		awaitSID:      cfg.allocates,
	}
	if !cfg.advertises && granted(g, cplane.CapabilityAdvertise) {
		// There may be no allocation event to trigger this withdrawal.
		c.reconcileAdvertise()
	}
	if !cfg.allocates {
		if granted(g, cplane.CapabilityLocalSID) {
			if err := client.ApplyLocalSIDs(nil); err != nil && !errors.Is(err, cplane.ErrBeginRefused) {
				return nil, fmt.Errorf("release local sid: %w", err)
			}
		}
		return c, nil
	}
	if err := c.applyLocalSID(cfg.InitialAgreedVer); err != nil {
		return nil, fmt.Errorf("declare local sid: %w", err)
	}
	return c, nil
}

func (c *Controller) applyLocalSID(agreedVer uint8) error {
	c.wantAgreed = agreedVer
	c.sidOwed = true
	sids := []cplane.LocalSID{{
		Name:        c.cfg.LocalSIDName,
		Locator:     c.cfg.Locator,
		Slot:        c.cfg.Slot,
		DecapVRF:    c.cfg.DecapVRF,
		ArgumentLen: sidArgBits,
		AuxRaw:      EncodeAux(c.cfg.MinVer, agreedVer, c.cfg.args),
	}}
	if err := c.client.ApplyLocalSIDs(sids); err != nil {
		return err
	}
	c.agreedVer = agreedVer
	c.sidOwed = false
	// The host holds declarations until a replay is published and keeps
	// only the newest of each kind, moved to the end: advertising again
	// keeps the advertisement after the local SID it names.
	if c.localSID != "" {
		c.advDirty = true
	}
	return nil
}

// Update processes a batch of host events and reconciles advertisements,
// cooperative version agreement, Local SID aux state, and headend entries.
//
// The end of a BGP replay advertises again whenever the SID is known. With an
// input context the host withdraws the advertisements when the input is lost,
// and discards an advertisement it held for a replay that a new replay
// replaces; neither comes with a new allocation event when the SID address
// stays the same. The advertisement is declared after the local SID the
// replay end declares again, so the host applies them in that order.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	sidUpdated, replayEnded := c.trackEvents(events)
	if sidUpdated || (replayEnded && c.localSID != "") {
		c.advDirty = true
	}
	if c.view.Apply(events) && c.view.Replayed() {
		if c.cfg.groups {
			c.reconcileGroups(replayEnded)
		} else {
			c.reconcilePeerRoutes()
		}
	}
	if c.advDirty {
		c.reconcileAdvertise()
	}
	return nil
}

func (c *Controller) trackEvents(events []cplane.Event) (sidUpdated, replayEnded bool) {
	for _, ev := range events {
		switch ev.Kind {
		case cplane.EventLocalSID:
			if ev.LocalSID.Name == c.cfg.LocalSIDName {
				if ev.LocalSID.SID != "" {
					c.awaitSID = false
				}
				changed := c.localSID != ev.LocalSID.SID || c.sidStructure != ev.LocalSID.SIDStructure
				if changed {
					c.localSID = ev.LocalSID.SID
					c.sidStructure = ev.LocalSID.SIDStructure
					c.sessions = c.sessionsForSID()
				}
				if changed || (c.redeclareAdv && ev.LocalSID.SID != "") {
					c.redeclareAdv = false
					sidUpdated = true
				}
			}
		case cplane.EventStartOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				c.restating = true
				c.inputWait = false
				c.redeclareAdv = true
				clear(c.dirtyPrefixes)
			}
		case cplane.EventEndOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				c.inputWait = false
				c.redeclareAdv = true
				replayEnded = true
			}
		case cplane.EventRoute:
			if ev.Route.Family == c.cfg.Family {
				c.sawPeerRoutes = true
			}
			c.recordDirtyRoute(ev.Route)
		}
	}
	return sidUpdated, replayEnded
}

func (c *Controller) recordDirtyRoute(r cplane.Route) {
	if !c.cfg.groups || !c.cfg.receives || r.Family != c.cfg.Family {
		return
	}
	if nlri, err := DecodeOpaqueSessionNLRI(r.OpaqueNLRI); err == nil {
		c.dirtyPrefixes[nlri.Prefix.String()] = struct{}{}
		return
	}
	if p, ok := decodePrefixKey(r.OpaqueRouteKey); ok {
		c.dirtyPrefixes[p.String()] = struct{}{}
	}
}

func decodePrefixKey(key []byte) (netip.Prefix, bool) {
	if len(key) < 5 || key[4] > 32 {
		return netip.Prefix{}, false
	}
	addr := netip.AddrFrom4([4]byte{key[0], key[1], key[2], key[3]})
	return netip.PrefixFrom(addr, int(key[4])).Masked(), true
}

// Tick declares again what the host has not applied yet: the local SID and
// its aux, the advertisements, and without an input context the headend set.
func (c *Controller) Tick(_ int64) {
	if c.sidOwed || c.awaitSID {
		c.retryLocalSID()
	}
	if c.advDirty {
		c.reconcileAdvertise()
	}
	if c.headendOwed && c.view.Replayed() {
		c.reconcilePeerRoutes()
	}
}

func (c *Controller) retryLocalSID() {
	if err := c.applyLocalSID(c.wantAgreed); err != nil {
		c.failed(declLocalSID, "opaque-session local sid: "+err.Error())
		return
	}
	c.applied(declLocalSID)
}

// failed logs a failed declaration, at warning level the first time since
// the kind last applied and at debug level while it keeps being retried.
func (c *Controller) failed(kind declKind, msg string) {
	level := cplane.LogWarn
	if c.failing&kind != 0 {
		level = cplane.LogDebug
	}
	c.failing |= kind
	c.log(level, msg)
}

func (c *Controller) applied(kind declKind) { c.failing &^= kind }

// Compute the same destination as a peer and compare the word read by
// plugin-opaque-session against the entire aux, including prev_session_arg.
// A layout we cannot model is not evidence that the endpoint drops traffic.
func (c *Controller) sessionsForSID() []SessionSpec {
	if c.localSID == "" || !c.cfg.advertises {
		return nil
	}
	base, err := netip.ParseAddr(c.localSID)
	if err != nil {
		c.log(cplane.LogWarn, "opaque-session cannot check local SID: "+err.Error())
		return c.cfg.LocalSessions
	}
	st := c.sidStructure
	var kept []SessionSpec
	var dropped []string
	for _, s := range c.cfg.LocalSessions {
		dst, err := cplane.WithSIDArgument(base, st, sidArgBits, uint64(s.SessionArg))
		if err != nil {
			c.log(cplane.LogWarn, "opaque-session cannot check endpoint word: "+err.Error())
			return c.cfg.LocalSessions
		}
		addr := dst.As16()
		word := binary.BigEndian.Uint32(addr[sidArgOffset/8:])
		if slices.Contains(c.cfg.args, word) {
			kept = append(kept, s)
		} else {
			dropped = append(dropped, fmt.Sprintf("%s (argument %d, word %d)", s.parsed, s.SessionArg, word))
		}
	}
	if len(dropped) > 0 {
		c.log(cplane.LogWarn, fmt.Sprintf("opaque-session local SID %s structure %d/%d/%d/%d: endpoint rejects the word at bit %d for %s; omitting these sessions",
			c.localSID, st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen, st.ArgumentLen, sidArgOffset, someOf(dropped)))
	}
	return kept
}

func (c *Controller) reconcileAdvertise() {
	routes := make([]cplane.AdvertisedRoute, 0, len(c.sessions))
	for _, s := range c.sessions {
		nlri, err := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{
			Prefix:     s.parsed,
			MinVer:     c.cfg.MinVer,
			MaxVer:     c.cfg.MaxVer,
			SessionArg: s.SessionArg,
		})
		if err != nil {
			// parseConfig accepted only IPv4 prefixes, so a retry would fail the same way.
			c.log(cplane.LogError, err.Error())
			c.advDirty = false
			return
		}
		routes = append(routes, cplane.AdvertisedRoute{
			Family:           c.cfg.Family,
			SRv6SID:          c.localSID,
			EndpointBehavior: c.cfg.Behavior,
			NextHop:          c.cfg.NextHop,
			OpaqueNLRI:       nlri,
		})
	}
	// Accepted with routes waiting, the declaration stands: the host
	// advertises them once they can go out.
	if err := c.client.ApplyAdvertise(routes); !cplane.Accepted(err) {
		c.advDirty = !errors.Is(err, cplane.ErrBeginRefused)
		c.failed(declAdvertise, "opaque-session advertise: "+err.Error())
		return
	}
	c.advDirty = false
	c.applied(declAdvertise)
}

func (c *Controller) reconcilePeerRoutes() {
	byPrefix, bestAgreed := c.collectEvaluated()
	if c.shouldSyncAgreedVer() {
		c.syncAgreedVer(bestAgreed, len(byPrefix), false)
	}
	if c.cfg.canHeadend {
		c.applyHeadends(byPrefix)
	}
}

func (c *Controller) reconcileGroups(replayEnded bool) {
	if c.inputWait && !replayEnded {
		return
	}
	byPrefix, bestAgreed := c.collectEvaluated()
	if c.shouldSyncAgreedVer() {
		c.syncAgreedVer(bestAgreed, len(byPrefix), replayEnded)
	} else if replayEnded {
		// On recovery replay after input loss, re-declare the Local SID even
		// when keeping InitialAgreedVer before peer routes arrive.
		c.syncAgreedVer(c.wantAgreed, len(byPrefix), true)
	}
	// A sender still negotiates, but the host refuses even an empty
	// group set without a headend grant. That refusal would stall input.
	if !c.cfg.canHeadend {
		return
	}
	if replayEnded || c.restating {
		c.restating = false
		clear(c.dirtyPrefixes)
		c.commitGroups(c.allGroups(byPrefix), true)
		return
	}
	if len(c.dirtyPrefixes) == 0 {
		return
	}
	groups := c.dirtyGroups(byPrefix)
	clear(c.dirtyPrefixes)
	c.commitGroups(groups, false)
}

func (c *Controller) shouldSyncAgreedVer() bool {
	return c.sawPeerRoutes || len(c.view.Routes()) > 0 || c.cfg.InitialAgreedVer == 0
}

func (c *Controller) collectEvaluated() (map[string]evaluatedRoute, uint8) {
	byPrefix := make(map[string]evaluatedRoute)
	var bestAgreed uint8
	for _, r := range c.view.Routes() {
		ev := c.evaluatePeerRoute(r)
		if !ev.matched {
			continue
		}
		if c.cfg.receives && !ev.noEntry {
			byPrefix[ev.entry.TriggerPrefix] = ev
		}
		if ev.agreed > bestAgreed {
			bestAgreed = ev.agreed
		}
	}
	return byPrefix, bestAgreed
}

// syncAgreedVer declares the local SID with bestAgreed in its aux. An aux
// still owed is declared with bestAgreed even when it equals the version last
// applied: the owed one was negotiated before it and must not be applied after.
func (c *Controller) syncAgreedVer(bestAgreed uint8, entryCount int, force bool) {
	if !c.cfg.allocates || (!force && !c.sidOwed && bestAgreed == c.agreedVer) {
		return
	}
	changed := bestAgreed != c.agreedVer
	if err := c.applyLocalSID(bestAgreed); err != nil {
		c.failed(declLocalSID, "opaque-session update aux: "+err.Error())
		return
	}
	c.applied(declLocalSID)
	if changed {
		c.log(cplane.LogInfo, fmt.Sprintf("opaque-session agreed_ver=%d entries=%d", bestAgreed, entryCount))
	}
}

func (c *Controller) allGroups(byPrefix map[string]evaluatedRoute) []cplane.GroupReplace {
	keys := sortedKeys(byPrefix)
	groups := make([]cplane.GroupReplace, 0, len(keys))
	for _, k := range keys {
		ev := byPrefix[k]
		groups = append(groups, c.buildGroup(k, ev, true))
	}
	return groups
}

func (c *Controller) dirtyGroups(byPrefix map[string]evaluatedRoute) []cplane.GroupReplace {
	keys := make([]string, 0, len(c.dirtyPrefixes))
	for k := range c.dirtyPrefixes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	groups := make([]cplane.GroupReplace, 0, len(keys))
	for _, k := range keys {
		ev, ok := byPrefix[k]
		groups = append(groups, c.buildGroup(k, ev, ok))
	}
	return groups
}

func (c *Controller) buildGroup(prefix string, ev evaluatedRoute, present bool) cplane.GroupReplace {
	g := cplane.GroupReplace{Key: prefix, Context: c.cfg.InputContext}
	if !present {
		return g
	}
	if ev.source != 0 {
		g.Sources = []uint64{ev.source}
	}
	g.Headends = []cplane.HeadendEntry{ev.entry}
	return g
}

func (c *Controller) commitGroups(groups []cplane.GroupReplace, complete bool) {
	if len(groups) == 0 {
		if complete {
			c.applyGroupBatch(nil, true)
		}
		return
	}
	for len(groups) > 0 {
		n := min(len(groups), maxGroupsPerCommit)
		batch := groups[:n]
		groups = groups[n:]
		last := len(groups) == 0
		if !c.applyGroupBatch(batch, complete && last) {
			return
		}
	}
}

func (c *Controller) applyGroupBatch(batch []cplane.GroupReplace, complete bool) bool {
	apply := c.client.ApplyGroups
	if complete {
		apply = c.client.CompleteGroups
	}
	err := apply(batch)
	if err == nil {
		return true
	}
	if errors.Is(err, cplane.ErrBeginRefused) {
		c.inputWait = true
		c.log(cplane.LogInfo, "opaque-session input not ready; waiting for replay")
		return false
	}
	// commitGroups stops at a refused batch. The host replays the input
	// after a commit it failed, and the replay declares every group again.
	// The only GroupError this controller can get names a headend_vrf on a
	// host without FeatureHeadendVRF (the text of ErrNoHeadendVRF); every
	// group with an entry carries that VRF, so no such group can be
	// declared there.
	c.log(cplane.LogWarn, "opaque-session groups: "+err.Error())
	return false
}

func (c *Controller) evaluatePeerRoute(r cplane.Route) evaluatedRoute {
	if r.Family != c.cfg.Family {
		return evaluatedRoute{}
	}
	if c.cfg.Behavior != 0 && r.EndpointBehavior != c.cfg.Behavior {
		return evaluatedRoute{}
	}
	nlri, err := DecodeOpaqueSessionNLRI(r.OpaqueNLRI)
	if err != nil || !c.cfg.allowsReceive(nlri.Prefix) {
		return evaluatedRoute{}
	}
	agreed, ok := NegotiateVersion(c.cfg.MinVer, c.cfg.MaxVer, nlri.MinVer, nlri.MaxVer)
	if !ok {
		return evaluatedRoute{}
	}
	sidAddr, err := netip.ParseAddr(r.SRv6SID)
	if err != nil || !sidAddr.Is6() {
		return evaluatedRoute{}
	}
	targetSID, err := cplane.WithSIDArgument(sidAddr, r.SIDStructure, sidArgBits, uint64(nlri.SessionArg))
	if err != nil {
		c.log(cplane.LogWarn, "opaque-session WithSIDArgument: "+err.Error())
		return evaluatedRoute{}
	}
	if !cplane.IsSRv6NodeAddr(targetSID) {
		return evaluatedRoute{agreed: agreed, matched: true, noEntry: true}
	}
	return evaluatedRoute{
		entry: cplane.HeadendEntry{
			TriggerPrefix: nlri.Prefix.String(),
			Segments:      []string{targetSID.String()},
			SrcAddr:       c.cfg.HeadendSrc,
			VRF:           c.cfg.HeadendVRF,
		},
		source:  r.SourceHandle,
		agreed:  agreed,
		matched: true,
	}
}

func (c *Controller) applyHeadends(byPrefix map[string]evaluatedRoute) {
	keys := sortedKeys(byPrefix)
	entries := make([]cplane.HeadendEntry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, byPrefix[k].entry)
	}
	if err := c.client.ApplyHeadendV4(entries); err != nil {
		// A refused begin is a registration without the headend
		// capability, which no retry changes.
		c.headendOwed = !errors.Is(err, cplane.ErrBeginRefused)
		c.failed(declHeadend, "opaque-session headend_v4: "+err.Error())
		return
	}
	c.headendOwed = false
	c.applied(declHeadend)
}

func sortedKeys(m map[string]evaluatedRoute) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
