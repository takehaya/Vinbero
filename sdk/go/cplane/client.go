package cplane

import (
	"errors"
	"strconv"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

type Status int32

const (
	StatusOK Status = iota
	StatusInvalid
	StatusDenied
	StatusInternal
	// StatusWaiting is a commit the host accepted, which replaced the
	// previous declaration of its kind, with part of it not applied yet:
	// routes of an advertisement set that wait for a VRF binding, a local
	// SID, a lease or BGP, and that the host advertises on its own once
	// they can go out, or the withdrawal of a route the set leaves out,
	// which the host retries. Commit returns it as an *ApplyError; Accepted tells
	// it apart from a refusal.
	StatusWaiting
)

// Accepted reports whether err, from an Apply method, is nil or a commit the
// host accepted with part of it waiting (StatusWaiting): the declaration
// stands and need not be repeated. A host older than StatusWaiting refuses
// what it cannot apply instead, which Accepted reports as not accepted.
func Accepted(err error) bool {
	var apply *ApplyError
	return err == nil || (errors.As(err, &apply) && apply.Stage == "commit" && apply.Status == StatusWaiting)
}

// Host is the declaration transport. guest.Host implements it in a WASM module;
// native tests can supply a recorder. Commit consumes its transaction on failure
// as well as success, matching the daemon ABI.
type Host interface {
	Begin(Kind) uint64
	Put(uint64, []byte) Status
	Commit(uint64) Status
	Abort(uint64)
}

var (
	ErrNoHost         = errors.New("cplane: no host configured")
	ErrBeginRefused   = errors.New("cplane: host refused to open declaration")
	ErrEntryTooLarge  = errors.New("cplane: entry exceeds chunk size")
	ErrNoHeadendPaths = errors.New("cplane: this host does not support headend paths")

	// ErrNoHeadendVRF refuses a headend entry naming a VRF for a host that
	// does not report FeatureHeadendVRF: it would write the entry into the
	// global VRF. Nothing is sent.
	ErrNoHeadendVRF = errors.New("cplane: this host does not place headend entries in a named VRF (no headend VRF feature); declare the entry without a VRF or use a daemon that has the feature")
	// ErrNoLocalSIDArgument refuses a local SID declaring a non-zero
	// ArgumentLen for a host that does not report FeatureLocalSIDArgument:
	// an older host would ignore the field and install a /128 dispatch entry.
	ErrNoLocalSIDArgument = errors.New("cplane: this host does not support parameterized local SIDs (no local SID argument feature); declare argument_len=0 or use a daemon that has the feature")
	// ErrNoLocalSIDCSID prevents an older host silently installing a /128.
	ErrNoLocalSIDCSID = errors.New("cplane: this host does not support NEXT-C-SID local SIDs (missing FeatureLocalSIDCSID)")
	// ErrNoScopedBGPMetadata refuses an advertised route carrying custom
	// Prefix-SID Sub-Sub-TLVs or Large Communities for a host that does not
	// report FeatureScopedBGPMetadata.
	ErrNoScopedBGPMetadata = errors.New("cplane: this host does not support scoped BGP metadata (no scoped BGP metadata feature); omit metadata or use a daemon that has the feature")
	// ErrNoOpaqueFamilies refuses an advertised route carrying OpaqueNLRI for
	// a host that does not report FeatureOpaqueFamilies.
	ErrNoOpaqueFamilies = errors.New("cplane: this host does not support opaque BGP families (no opaque families feature); use a daemon that has the feature")
)

type ApplyError struct {
	Stage  string
	Status Status
}

func (e *ApplyError) Error() string {
	return "cplane: " + e.Stage + " failed with status " + strconv.Itoa(int(e.Status))
}

// Client submits complete desired sets. A nil or empty slice removes this
// plugin's entries of that kind. Live commits are synchronous and can partially
// apply before failing. During initialization the daemon stages commits until
// publication and owns retries of those staged declarations.
type Client struct {
	Host Host
	// MaxChunkBytes bounds each apply_put buffer, including protobuf framing.
	// Zero uses 32 KiB; set a smaller value for a host with a lower buffer limit.
	MaxChunkBytes int
}

func (c *Client) ApplyHeadendV4(entries []HeadendEntry) error {
	if err := c.checkHeadendVRFs(entries); err != nil {
		return err
	}
	return c.apply(HeadendV4, len(entries), func(i int) []byte { return encodeHeadend(entries[i]) })
}
func (c *Client) ApplyHeadendV6(entries []HeadendEntry) error {
	if err := c.checkHeadendVRFs(entries); err != nil {
		return err
	}
	return c.apply(HeadendV6, len(entries), func(i int) []byte { return encodeHeadend(entries[i]) })
}

// FeatureHost is a Host that reports what it implements (the
// input_features bitmap). guest.Host is one.
type FeatureHost interface {
	Features() uint64
}

// checkHeadendVRFs refuses entries naming a VRF unless the host reports
// FeatureHeadendVRF. A host that does not would ignore the field and write
// the entry into the global VRF. An entry naming no VRF, or "global",
// needs nothing from the host.
func (c *Client) checkHeadendVRFs(entries []HeadendEntry) error {
	var features uint64
	if fh, ok := c.Host.(FeatureHost); ok {
		features = fh.Features()
	}
	for _, e := range entries {
		if (len(e.Paths) > 0 || e.FailClosed) && features&FeatureHeadendPaths == 0 {
			return ErrNoHeadendPaths
		}
		if e.VRF != "" && e.VRF != "global" && features&FeatureHeadendVRF == 0 {
			return ErrNoHeadendVRF
		}
	}
	return nil
}
func (c *Client) ApplyAdvertise(routes []AdvertisedRoute) error {
	if err := c.checkAdvertisedMetadata(routes); err != nil {
		return err
	}
	if err := c.checkAdvertisedOpaque(routes); err != nil {
		return err
	}
	return c.apply(Advertise, len(routes), func(i int) []byte { return encodeAdvertised(routes[i]) })
}

func (c *Client) checkAdvertisedOpaque(routes []AdvertisedRoute) error {
	for _, r := range routes {
		if len(r.OpaqueNLRI) == 0 {
			continue
		}
		if fh, ok := c.Host.(FeatureHost); ok && fh.Features()&FeatureOpaqueFamilies != 0 {
			return nil
		}
		return ErrNoOpaqueFamilies
	}
	return nil
}

func (c *Client) checkAdvertisedMetadata(routes []AdvertisedRoute) error {
	for _, r := range routes {
		if len(r.PrefixSIDSubSubTLVs) == 0 && len(r.LargeCommunities) == 0 {
			continue
		}
		if fh, ok := c.Host.(FeatureHost); ok && fh.Features()&FeatureScopedBGPMetadata != 0 {
			return nil
		}
		return ErrNoScopedBGPMetadata
	}
	return nil
}
func (c *Client) ApplyLocalSIDs(sids []LocalSID) error {
	if err := c.checkLocalSIDFeatures(sids); err != nil {
		return err
	}
	return c.apply(LocalSIDs, len(sids), func(i int) []byte { return encodeLocalSID(sids[i]) })
}

func (c *Client) checkLocalSIDFeatures(sids []LocalSID) error {
	var required uint64
	for _, s := range sids {
		if s.ArgumentLen != 0 {
			required |= FeatureLocalSIDArgument
		}
		if s.CSIDFlavor != CSIDFlavorNone || s.ExpectedCSIDFormat != "" {
			required |= FeatureLocalSIDCSID
		}
	}
	if required == 0 {
		return nil
	}
	if fh, ok := c.Host.(FeatureHost); ok {
		required &^= fh.Features()
	}
	if required&FeatureLocalSIDArgument != 0 {
		return ErrNoLocalSIDArgument
	}
	if required&FeatureLocalSIDCSID != 0 {
		return ErrNoLocalSIDCSID
	}
	return nil
}

// chunkLimit is how many bytes one chunk, and so one entry, may hold.
func (c *Client) chunkLimit() int {
	if c.MaxChunkBytes > 0 {
		return c.MaxChunkBytes
	}
	return 32 << 10
}

func (c *Client) apply(kind Kind, count int, encode func(int) []byte) error {
	if c.Host == nil {
		return ErrNoHost
	}
	limit := c.chunkLimit()
	gen := c.Host.Begin(kind)
	if gen == 0 {
		return ErrBeginRefused
	}
	closed := false
	defer func() {
		if !closed {
			c.Host.Abort(gen)
		}
	}()
	var chunk []byte
	put := func() error {
		if status := c.Host.Put(gen, chunk); status != StatusOK {
			return &ApplyError{Stage: "put", Status: status}
		}
		chunk = chunk[:0]
		return nil
	}
	for i := 0; i < count; i++ {
		entry := encode(i)
		if len(entry) > limit {
			return ErrEntryTooLarge
		}
		if len(chunk) > 0 && len(chunk)+len(entry) > limit {
			if err := put(); err != nil {
				return err
			}
		}
		chunk = append(chunk, entry...)
	}
	if len(chunk) > 0 {
		if err := put(); err != nil {
			return err
		}
	}
	status := c.Host.Commit(gen)
	closed = true
	if status != StatusOK {
		return &ApplyError{Stage: "commit", Status: status}
	}
	return nil
}

func encodeHeadend(entry HeadendEntry) []byte {
	var chunk wire.Encoder
	chunk.Message(1, encodeHeadendBody(entry))
	return chunk
}
func encodeHeadendBody(entry HeadendEntry) []byte {
	var body wire.Encoder
	body.String(1, entry.TriggerPrefix)
	for _, sid := range entry.Segments {
		body.Message(2, []byte(sid))
	}
	body.String(3, entry.SrcAddr)
	body.Uint(4, uint64(entry.Mode))
	body.String(5, entry.VRF)
	for _, p := range entry.Paths {
		var path wire.Encoder
		for _, seg := range p.Segments {
			path.Message(1, []byte(seg))
		}
		path.String(2, p.SrcAddr)
		path.Uint(3, uint64(p.Mode))
		path.Uint(4, uint64(p.Weight))
		path.Uint(5, uint64(p.Tier))
		if p.Probe != nil {
			var probe wire.Encoder
			probe.String(1, p.Probe.Dst)
			for _, seg := range p.Probe.Transit {
				probe.Message(2, []byte(seg))
			}
			path.Message(6, probe)
		}
		body.Message(6, path)
	}
	if entry.FailClosed {
		body.Uint(7, 1)
	}
	return body
}

func encodeAdvertised(route AdvertisedRoute) []byte {
	var body, chunk wire.Encoder
	body.String(1, route.Family)
	body.String(3, route.Prefix)
	body.String(4, route.SRv6SID)
	body.Uint(5, uint64(route.EndpointBehavior))
	body.String(7, route.NextHop)
	body.String(8, route.VRF)
	for _, sub := range route.PrefixSIDSubSubTLVs {
		var sb wire.Encoder
		sb.Uint(1, uint64(sub.Type))
		sb.Bytes(2, sub.Value)
		body.Message(9, sb)
	}
	for _, lc := range route.LargeCommunities {
		var lb wire.Encoder
		lb.Uint(1, uint64(lc.GlobalAdmin))
		lb.Uint(2, uint64(lc.LocalData1))
		lb.Uint(3, uint64(lc.LocalData2))
		body.Message(10, lb)
	}
	body.Bytes(11, route.OpaqueNLRI)
	chunk.Message(2, body)
	return chunk
}
func encodeLocalSID(sid LocalSID) []byte {
	var body, chunk wire.Encoder
	body.String(1, sid.Name)
	body.String(2, sid.Locator)
	body.Uint(3, uint64(sid.Slot))
	body.Bytes(4, sid.AuxRaw)
	body.String(5, sid.DecapVRF)
	body.Uint(6, uint64(sid.ArgumentLen))
	body.Uint(7, uint64(sid.CSIDFlavor))
	body.String(8, sid.ExpectedCSIDFormat)
	chunk.Message(3, body)
	return chunk
}
