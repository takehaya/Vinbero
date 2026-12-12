package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

const (
	opaqueNLRILen = 12
	auxLen        = 8
	auxSchemaVer  = 1
	sidArgBits    = 32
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
	SchemaVersion   int           `json:"schema_version"`
	Family          string        `json:"family"`
	Behavior        uint32        `json:"behavior"`
	Locator         string        `json:"locator"`
	Slot            uint32        `json:"slot"`
	LocalSIDName    string        `json:"local_sid_name"`
	DecapVRF        string        `json:"decap_vrf"`
	HeadendVRF      string        `json:"headend_vrf"`
	HeadendSrc      string        `json:"headend_src"`
	NextHop         string        `json:"next_hop"`
	MinVer          uint8         `json:"min_ver"`
	MaxVer          uint8         `json:"max_ver"`
	LocalSessions   []SessionSpec `json:"local_sessions"`
	ReceivePrefixes []string      `json:"receive_prefixes"`

	receive []netip.Prefix
}

// OpaqueSessionNLRI is the 12-byte wire schema carried in the custom (AFI, SAFI)
// opaque NLRI. Bytes 0..4 (IPv4 prefix + prefix length) form the 5-byte primary key.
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

// EncodeAux encodes the 8-byte plugin_opaque_session_aux struct shared with the
// XDP endpoint plugin (network-order __be32 expected_arg, endian-neutral).
func EncodeAux(minVer, agreedVer uint8, expectedArg uint32) []byte {
	out := make([]byte, auxLen)
	out[0] = auxSchemaVer
	out[1] = minVer
	out[2] = agreedVer
	out[3] = 0
	binary.BigEndian.PutUint32(out[4:8], expectedArg)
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

func parseConfig(raw []byte) (Config, error) {
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("opaque-session config: %w", err)
	}
	if cfg.SchemaVersion != 1 {
		return Config{}, fmt.Errorf("opaque-session config: unsupported schema_version %d", cfg.SchemaVersion)
	}
	if cfg.Family == "" || cfg.Locator == "" || cfg.Slot == 0 {
		return Config{}, errors.New("opaque-session config: family, locator, and slot are required")
	}
	if cfg.LocalSIDName == "" {
		cfg.LocalSIDName = "opaque-session"
	}
	if cfg.MinVer == 0 || cfg.MaxVer < cfg.MinVer {
		return Config{}, fmt.Errorf("opaque-session config: invalid version range [%d, %d]", cfg.MinVer, cfg.MaxVer)
	}
	if err := parseSessionSpecs(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func parseSessionSpecs(cfg *Config) error {
	for i := range cfg.LocalSessions {
		p, err := netip.ParsePrefix(cfg.LocalSessions[i].Prefix)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("opaque-session config: invalid local session prefix %q", cfg.LocalSessions[i].Prefix)
		}
		cfg.LocalSessions[i].parsed = p.Masked()
	}
	for _, s := range cfg.ReceivePrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("opaque-session config: invalid receive prefix %q", s)
		}
		cfg.receive = append(cfg.receive, p.Masked())
	}
	return nil
}

func (c Config) allowsReceive(p netip.Prefix) bool {
	if len(c.receive) == 0 {
		return true
	}
	for _, allowed := range c.receive {
		if allowed.Contains(p.Addr()) && p.Bits() >= allowed.Bits() {
			return true
		}
	}
	return false
}

// Controller drives bidirectional cooperative negotiation over a custom opaque
// BGP family paired with a parameterized SRv6 Local SID and XDP endpoint plugin.
type Controller struct {
	cfg       Config
	client    *cplane.Client
	log       func(cplane.LogLevel, string)
	view      *cplane.OpaqueRouteView
	localSID  string
	agreedVer uint8
	advDirty  bool
}

// NewController validates config, declares the parameterized Local SID, and
// returns a ready Controller.
func NewController(raw []byte, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	c := &Controller{
		cfg:    cfg,
		client: client,
		log:    log,
		view:   cplane.NewOpaqueRouteView(),
	}
	if err := c.applyLocalSID(0); err != nil {
		return nil, fmt.Errorf("declare local sid: %w", err)
	}
	return c, nil
}

func (c *Controller) expectedArg() uint32 {
	if len(c.cfg.LocalSessions) == 0 {
		return 0
	}
	return c.cfg.LocalSessions[0].SessionArg
}

func (c *Controller) applyLocalSID(agreedVer uint8) error {
	sids := []cplane.LocalSID{{
		Name:        c.cfg.LocalSIDName,
		Locator:     c.cfg.Locator,
		Slot:        c.cfg.Slot,
		DecapVRF:    c.cfg.DecapVRF,
		ArgumentLen: sidArgBits,
		AuxRaw:      EncodeAux(c.cfg.MinVer, agreedVer, c.expectedArg()),
	}}
	if err := c.client.ApplyLocalSIDs(sids); err != nil {
		return err
	}
	c.agreedVer = agreedVer
	return nil
}

// Update processes a batch of host events and reconciles advertisements,
// cooperative version agreement, Local SID aux state, and headend entries.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	sidUpdated := false
	for _, ev := range events {
		if ev.Kind == cplane.EventLocalSID && ev.LocalSID.Name == c.cfg.LocalSIDName {
			if c.localSID != ev.LocalSID.SID {
				c.localSID = ev.LocalSID.SID
				sidUpdated = true
			}
		}
	}
	if sidUpdated {
		c.advDirty = true
		c.reconcileAdvertise()
	}
	if c.view.Apply(events) && c.view.Replayed() {
		c.reconcilePeerRoutes()
	}
	return nil
}

// Tick retries advertisement when an earlier ApplyAdvertise failed transiently.
func (c *Controller) Tick(_ int64) {
	if c.advDirty {
		c.reconcileAdvertise()
	}
}

func (c *Controller) reconcileAdvertise() {
	if c.localSID == "" || len(c.cfg.LocalSessions) == 0 {
		if err := c.client.ApplyAdvertise(nil); err != nil {
			c.log(cplane.LogWarn, "opaque-session withdraw: "+err.Error())
			return
		}
		c.advDirty = false
		return
	}
	routes := make([]cplane.AdvertisedRoute, 0, len(c.cfg.LocalSessions))
	for _, s := range c.cfg.LocalSessions {
		nlri, err := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{
			Prefix:     s.parsed,
			MinVer:     c.cfg.MinVer,
			MaxVer:     c.cfg.MaxVer,
			SessionArg: s.SessionArg,
		})
		if err != nil {
			c.log(cplane.LogError, err.Error())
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
	if err := c.client.ApplyAdvertise(routes); err != nil {
		c.log(cplane.LogWarn, "opaque-session advertise: "+err.Error())
		return
	}
	c.advDirty = false
}

func (c *Controller) reconcilePeerRoutes() {
	byPrefix := make(map[string]cplane.HeadendEntry)
	var bestAgreed uint8
	for _, r := range c.view.Routes() {
		entry, agreed, ok := c.evaluatePeerRoute(r)
		if !ok {
			continue
		}
		byPrefix[entry.TriggerPrefix] = entry
		if agreed > bestAgreed {
			bestAgreed = agreed
		}
	}
	if bestAgreed != c.agreedVer {
		if err := c.applyLocalSID(bestAgreed); err != nil {
			c.log(cplane.LogWarn, "opaque-session update aux: "+err.Error())
		} else {
			c.log(cplane.LogInfo, fmt.Sprintf("opaque-session agreed_ver=%d entries=%d", bestAgreed, len(byPrefix)))
		}
	}
	c.applyHeadends(byPrefix)
}

func (c *Controller) evaluatePeerRoute(r cplane.Route) (cplane.HeadendEntry, uint8, bool) {
	if r.Family != c.cfg.Family {
		return cplane.HeadendEntry{}, 0, false
	}
	if c.cfg.Behavior != 0 && r.EndpointBehavior != c.cfg.Behavior {
		return cplane.HeadendEntry{}, 0, false
	}
	nlri, err := DecodeOpaqueSessionNLRI(r.OpaqueNLRI)
	if err != nil || !c.cfg.allowsReceive(nlri.Prefix) {
		return cplane.HeadendEntry{}, 0, false
	}
	agreed, ok := NegotiateVersion(c.cfg.MinVer, c.cfg.MaxVer, nlri.MinVer, nlri.MaxVer)
	if !ok {
		return cplane.HeadendEntry{}, 0, false
	}
	sidAddr, err := netip.ParseAddr(r.SRv6SID)
	if err != nil || !sidAddr.Is6() {
		return cplane.HeadendEntry{}, 0, false
	}
	targetSID, err := cplane.WithSIDArgument(sidAddr, r.SIDStructure, sidArgBits, uint64(nlri.SessionArg))
	if err != nil {
		c.log(cplane.LogWarn, "opaque-session WithSIDArgument: "+err.Error())
		return cplane.HeadendEntry{}, 0, false
	}
	return cplane.HeadendEntry{
		TriggerPrefix: nlri.Prefix.String(),
		Segments:      []string{targetSID.String()},
		SrcAddr:       c.cfg.HeadendSrc,
		VRF:           c.cfg.HeadendVRF,
	}, agreed, true
}

func (c *Controller) applyHeadends(byPrefix map[string]cplane.HeadendEntry) {
	keys := make([]string, 0, len(byPrefix))
	for k := range byPrefix {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	entries := make([]cplane.HeadendEntry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, byPrefix[k])
	}
	if err := c.client.ApplyHeadendV4(entries); err != nil {
		c.log(cplane.LogWarn, "opaque-session headend_v4: "+err.Error())
	}
}
