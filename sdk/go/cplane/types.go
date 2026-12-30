// Package cplane provides typed events, desired-set declarations and a BGP
// prefix-route view for control-plane plugins. It can run under standard Go, TinyGo or in
// native Go tests. Package guest supplies the WASM entry points and host calls.
// Ownership, scope enforcement and map reconciliation belong to the daemon.
package cplane

type EventKind uint32

const (
	EventRoute         EventKind = 1
	EventMAC           EventKind = 2
	EventEndOfReplay   EventKind = 3
	EventLocalSID      EventKind = 5
	EventStartOfReplay EventKind = 6
	EventObservation   EventKind = 7
	BGPSource                    = "bgp"
)

type Event struct {
	Kind         EventKind
	Sequence     uint64
	Route        Route
	MAC          MACEvent
	ReplaySource string
	LocalSID     LocalSIDAllocated
	Observation  Observation
}

// IsObservation includes replay markers for any observation topic.
func (e *Event) IsObservation() bool {
	return e.Kind == EventObservation || e.Observation.Topic != ""
}

// Observation owns its value. A removed key carries no value.
type Observation struct {
	Topic, Key       string
	PublicationState string // absent, pending, current or stale on plugin:<name>
	Value            []byte
	Removed          bool
}

// FeatureObservation says the host can send observations to a guest
// reporting the same bit. Older hosts ignore the guest export.
const FeatureObservation uint64 = 1024

// FeatureLS says an input context can request BGP-LS paths by peer.
const FeatureLS uint64 = 8192

// Route owns its strings and bytes; they survive the host freeing its buffer.
type Route struct {
	Family              string
	Withdraw            bool
	Peer                string
	PathID              uint32
	EndpointBehavior    uint32
	RD                  string
	Prefix              string
	SRv6SID             string
	NextHop             string
	RouteTargets        []string
	Color               uint32
	MAC                 string
	IPAddr              string
	EthernetTag         uint32
	ESI                 []byte
	UnknownAttributes   []UnknownAttribute
	BGPPath             *BGPPath
	Contexts            []string
	SIDStructure        SIDStructure
	PrefixSIDSubSubTLVs []PrefixSIDSubSubTLV
	LargeCommunities    []LargeCommunity
	OpaqueNLRI          []byte
	OpaqueRouteKey      []byte
	// SourceHandle names this path for a group built from it
	// (GroupReplace.Sources). The host derives it from the path's identity,
	// so an update and its withdrawal carry the same one, in every replay
	// and instance. Set only under an input policy.
	SourceHandle uint64
}

// PrefixSIDSubSubTLV carries one custom SRv6 Information Sub-Sub-TLV
// (type 2..254) inside an RFC 9252 BGP Prefix-SID attribute.
type PrefixSIDSubSubTLV struct {
	Type  uint8
	Value []byte
}

// LargeCommunity carries one RFC 8092 BGP Large Community
// (GlobalAdministrator:LocalDataPart1:LocalDataPart2).
type LargeCommunity struct {
	GlobalAdmin uint32
	LocalData1  uint32
	LocalData2  uint32
}

// String renders the canonical "GA:LD1:LD2" decimal form.
func (c LargeCommunity) String() string {
	return formatUint32(c.GlobalAdmin) + ":" + formatUint32(c.LocalData1) + ":" + formatUint32(c.LocalData2)
}

// SIDStructure describes the bit layout of an SRv6 SID (RFC 9252 §3.2.1.1).
type SIDStructure struct {
	LocatorBlockLen     uint8
	LocatorNodeLen      uint8
	FunctionLen         uint8
	ArgumentLen         uint8
	TranspositionLen    uint8
	TranspositionOffset uint8
}

// IsZero reports whether no SID Structure fields are set.
func (s SIDStructure) IsZero() bool { return s == (SIDStructure{}) }

// BGPPathCodec names the pinned GoBGP packet format, including its MUP fork.
const BGPPathCodec = "gobgp-463bc5ff-mup-draft01/binary-v1"

// FeatureBGPPath says that received BGP events carry the full packet model.
const FeatureBGPPath uint64 = 1
const FeatureInputContexts uint64 = 2

// FeatureHeadendVRF says the host places a headend entry in the VRF it
// names. Client refuses to send a HeadendEntry.VRF to a host without it,
// which would ignore the field and write the entry into the global VRF.
const FeatureHeadendVRF uint64 = 4

// FeatureHeadendPaths enables weighted paths, standby paths and probes.
const FeatureHeadendPaths uint64 = 4096

// FeatureLocalSIDArgument says the host honors LocalSID.ArgumentLen, installs
// parameterized local SIDs at /(LBL+LNL+FL) in sid_function_map, stamps
// matching SID Structure on advertisements, and reports SIDStructure on
// LocalSIDAllocated and Route events. Client refuses to send a non-zero
// LocalSID.ArgumentLen to a host without it.
const FeatureLocalSIDArgument uint64 = 8

// FeatureScopedBGPMetadata says the host honors scope-authorized custom
// Prefix-SID Sub-Sub-TLVs (types 2..254) and BGP Large Communities (RFC 8092)
// on AdvertisedRoute declarations and reports them on Route events. Client
// refuses to send metadata fields to a host without it.
const FeatureScopedBGPMetadata uint64 = 16

// FeatureOpaqueFamilies says the host honors operator-defined opaque BGP
// families (AdvertisedRoute.OpaqueNLRI, Route.OpaqueNLRI / Route.OpaqueRouteKey,
// and Grants.OpaqueFamilies). Client refuses to send OpaqueNLRI to a host
// without it.
const FeatureOpaqueFamilies uint64 = 32

// FeatureLocalSIDCSID says the host installs NEXT local SIDs at the
// locator's function prefix and retains the plugin's behavior codepoint.
const FeatureLocalSIDCSID uint64 = 64

// FeatureSRPolicy allows a guest to declare SR Policy candidates.
const FeatureSRPolicy uint64 = 2048

// BGPPath owns its buffers. Attributes include their flags/type/length headers.
// An encoding failure is explicit and may still leave a usable NLRI identity.
type BGPPath struct {
	Codec         string
	AFI           uint16
	SAFI          uint8
	NLRI          []byte
	RouteKey      []byte // Opaque host identity; excludes non-key NLRI fields.
	Attributes    [][]byte
	EncodingError string
	Metadata      BGPPathMetadata
}

type BGPPathMetadata struct {
	Age                int64 // Unix seconds as supplied by GoBGP.
	PeerASN            uint32
	PeerRouterID       string
	Stale              bool
	IsFromExternal     bool
	NoImplicitWithdraw bool
	IsNexthopInvalid   bool
	LocalPathID        uint32
	Best               *bool // nil when the source does not supply best-path status.
}

type UnknownAttribute struct {
	Type  uint32
	Flags uint32
	Value []byte
}

type MACEvent struct {
	BDID  uint32
	MAC   string
	Added bool
}

type LocalSIDAllocated struct {
	Name         string
	SID          string
	Locator      string
	SIDStructure SIDStructure
}

type Disposition uint32

const (
	Handled         Disposition = 1
	Quarantine      Disposition = 2
	InputIncomplete Disposition = 3
)

type EventResult struct {
	Sequence    uint64
	Disposition Disposition
	// Reason is a note for the daemon's log. EncodeResults sends it as
	// valid UTF-8.
	Reason string
}

type Kind uint32

const (
	HeadendV4      Kind = 1
	HeadendV6      Kind = 2
	Advertise      Kind = 3
	LocalSIDs      Kind = 4
	CompositionSet Kind = 5
	// Groups declares headends per group: see Client.ApplyGroups.
	Groups     Kind = 6
	SRPolicies Kind = 7
	Maps       Kind = 8
)

// HeadendEntry is one headend declaration. VRF names the VRF the entry
// belongs to: empty (or "global") is the global VRF, any other name must be
// an existing VRF the plugin's scope grants. Naming one needs a host that
// reports FeatureHeadendVRF.
type HeadendEntry struct {
	TriggerPrefix string
	Segments      []string
	SrcAddr       string
	Mode          uint32
	VRF           string
	Paths         []HeadendPath
	FailClosed    bool
}

type HeadendPath struct {
	Segments []string
	SrcAddr  string
	Mode     uint32
	Weight   uint32
	Tier     uint32
	Probe    *Probe
}

type Probe struct {
	Dst     string
	Transit []string
}

// AdvertisedRoute names a VRF; the host derives RD and RT from its binding.
// SRv6SID must be a SID allocated to this plugin by the host.
type AdvertisedRoute struct {
	Family              string
	Prefix              string
	SRv6SID             string
	EndpointBehavior    uint32
	NextHop             string
	VRF                 string
	PrefixSIDSubSubTLVs []PrefixSIDSubSubTLV
	LargeCommunities    []LargeCommunity
	OpaqueNLRI          []byte
}

// CSIDFlavor selects how a local SID matches a compressed destination.
type CSIDFlavor uint32

const (
	CSIDFlavorNone CSIDFlavor = 0
	CSIDFlavorNext CSIDFlavor = 1
)

// LocalSID names an allocation. Address stability holds within one daemon run;
// it does not extend across daemon restarts.
type LocalSID struct {
	Name        string
	Locator     string
	Slot        uint32
	AuxRaw      []byte
	DecapVRF    string
	ArgumentLen uint32
	// CSIDFlavorNext requires a uSID locator and ArgumentLen zero. The
	// endpoint plugin consumes the node and function and shifts the tail.
	CSIDFlavor CSIDFlavor
	// ExpectedCSIDFormat optionally requires the NEXT locator to use
	// F3216, F4816 or F3232. Use it when the endpoint assumes a layout.
	ExpectedCSIDFormat string
}

type LogLevel int32

const (
	LogDebug LogLevel = iota
	LogInfo
	LogWarn
	LogError
)
