package bgp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// MaxOpaqueNLRIBytes caps the wire byte size of a single plugin-defined opaque
// NLRI so a plugin cannot bloat MP_REACH_NLRI updates.
const MaxOpaqueNLRIBytes = 256

// OpaqueFamilySpec declaratively defines a custom (AFI, SAFI) family whose
// NLRI wire schema is owned by a control-plane plugin while BGP framing and
// destination primary-key extraction are performed generically by the speaker.
type OpaqueFamilySpec struct {
	Name            Family
	AFI             uint16
	SAFI            uint8
	FixedLen        int
	HeaderBeforeLen int
	LengthFieldLen  int
	KeyBytes        int
	HasRD           bool
	RDOffset        int
}

// OpaqueRoute is a decoded or originated route for a registered opaque family.
type OpaqueRoute struct {
	Family              Family
	NLRI                []byte
	RouteKey            []byte
	RD                  string
	RTs                 []string
	SRv6SID             string
	NextHop             string
	SIDStructure        SIDStructure
	Color               uint32
	EndpointBehavior    uint16
	PrefixSIDSubSubTLVs []PrefixSIDSubSubTLV
	LargeCommunities    []LargeCommunity
}

// Key returns the RouteKey that identifies this opaque route for withdrawal.
func (r OpaqueRoute) Key() RouteKey {
	return RouteKey{
		Family:    r.Family,
		RD:        r.RD,
		OpaqueKey: hex.EncodeToString(r.RouteKey),
	}
}

// IsBuiltinFamily reports whether f is one of Vinbero's built-in families.
func IsBuiltinFamily(f Family) bool {
	switch f {
	case FamilyVPNv4, FamilyVPNv6, FamilyIPv4Unicast, FamilyIPv6Unicast,
		FamilySRPolicyIPv6, FamilyEVPN, FamilyMUPIPv4, FamilyMUPIPv6, FamilyLS:
		return true
	default:
		return false
	}
}

func isBuiltinAFISAFI(afi uint16, safi uint8) bool {
	type code struct {
		afi  uint16
		safi uint8
	}
	switch (code{afi, safi}) {
	case code{1, 1}, code{2, 1}, code{1, 2}, code{2, 2},
		code{1, 4}, code{2, 4}, code{1, 128}, code{2, 128},
		code{1, 129}, code{2, 129}, code{25, 65}, code{25, 70},
		code{1, 132}, code{1, 7}, code{2, 7}, code{1, 133},
		code{1, 134}, code{2, 133}, code{2, 134}, code{25, 134},
		code{16397, 241}, code{16388, 71}, code{1, 73}, code{2, 73},
		code{1, 85}, code{2, 85}:
		return true
	default:
		return false
	}
}

// ValidateOpaqueFamilySpec checks framing, collision, and RD-offset invariants.
func ValidateOpaqueFamilySpec(spec OpaqueFamilySpec) error {
	if spec.Name == "" {
		return errors.New("opaque family: name is required")
	}
	if IsBuiltinFamily(spec.Name) {
		return fmt.Errorf("opaque family %q: collides with a built-in family name", spec.Name)
	}
	if spec.AFI == 0 || spec.SAFI == 0 {
		return fmt.Errorf("opaque family %q: AFI and SAFI must be non-zero", spec.Name)
	}
	if isBuiltinAFISAFI(spec.AFI, spec.SAFI) {
		return fmt.Errorf("opaque family %q: AFI=%d SAFI=%d collides with a built-in family",
			spec.Name, spec.AFI, spec.SAFI)
	}
	if err := validateOpaqueFraming(spec); err != nil {
		return fmt.Errorf("opaque family %q: %w", spec.Name, err)
	}
	if spec.HasRD {
		if err := validateOpaqueRDOffset(spec); err != nil {
			return fmt.Errorf("opaque family %q: %w", spec.Name, err)
		}
	}
	return nil
}

func validateOpaqueFraming(spec OpaqueFamilySpec) error {
	if spec.FixedLen < 0 || spec.HeaderBeforeLen < 0 || spec.KeyBytes < 0 {
		return errors.New("framing parameters must be non-negative")
	}
	if spec.FixedLen > MaxOpaqueNLRIBytes || spec.HeaderBeforeLen > MaxOpaqueNLRIBytes || spec.KeyBytes > MaxOpaqueNLRIBytes {
		return fmt.Errorf("framing length exceeds limit %d", MaxOpaqueNLRIBytes)
	}
	if spec.FixedLen > 0 {
		if spec.HeaderBeforeLen != 0 || spec.LengthFieldLen != 0 {
			return errors.New("fixed_len cannot be combined with length-delimited framing")
		}
		if spec.KeyBytes > spec.FixedLen {
			return fmt.Errorf("key_bytes (%d) exceeds fixed_len (%d)", spec.KeyBytes, spec.FixedLen)
		}
		return nil
	}
	if spec.LengthFieldLen != 1 && spec.LengthFieldLen != 2 {
		return fmt.Errorf("length_field_len must be 1 or 2 when fixed_len is 0 (got %d)", spec.LengthFieldLen)
	}
	hdrLen := spec.HeaderBeforeLen + spec.LengthFieldLen
	if spec.KeyBytes != 0 && (spec.KeyBytes < hdrLen || spec.KeyBytes <= spec.LengthFieldLen) {
		return fmt.Errorf("key_bytes (%d) must be 0 or >= header+length (%d) with non-empty key", spec.KeyBytes, hdrLen)
	}
	return nil
}

func validateOpaqueRDOffset(spec OpaqueFamilySpec) error {
	if spec.RDOffset < 0 || spec.RDOffset > MaxOpaqueNLRIBytes-8 {
		return fmt.Errorf("rd_offset %d must be in [0,%d]", spec.RDOffset, MaxOpaqueNLRIBytes-8)
	}
	rdEnd := spec.RDOffset + 8
	if spec.FixedLen > 0 {
		limit := spec.FixedLen
		if spec.KeyBytes > 0 {
			limit = spec.KeyBytes
		}
		if rdEnd > limit {
			return fmt.Errorf("RD range [%d:%d) exceeds key/NLRI length %d", spec.RDOffset, rdEnd, limit)
		}
		return nil
	}
	lenStart := spec.HeaderBeforeLen
	lenEnd := spec.HeaderBeforeLen + spec.LengthFieldLen
	if spec.RDOffset < lenEnd && rdEnd > lenStart {
		return fmt.Errorf("RD range [%d:%d) overlaps length field [%d:%d)", spec.RDOffset, rdEnd, lenStart, lenEnd)
	}
	if spec.KeyBytes > 0 && rdEnd > spec.KeyBytes {
		return fmt.Errorf("RD range [%d:%d) exceeds key_bytes %d", spec.RDOffset, rdEnd, spec.KeyBytes)
	}
	return nil
}

// FrameOpaqueBytes validates that raw contains one exact NLRI matching spec
// and returns its canonical RouteKey bytes.
func FrameOpaqueBytes(spec OpaqueFamilySpec, raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("opaque NLRI is empty")
	}
	if len(raw) > MaxOpaqueNLRIBytes {
		return nil, fmt.Errorf("opaque NLRI length %d exceeds limit %d", len(raw), MaxOpaqueNLRIBytes)
	}
	if spec.FixedLen > 0 {
		if len(raw) != spec.FixedLen {
			return nil, fmt.Errorf("opaque NLRI length %d does not match fixed_len %d", len(raw), spec.FixedLen)
		}
		keyLen := spec.KeyBytes
		if keyLen == 0 {
			keyLen = spec.FixedLen
		}
		return append([]byte(nil), raw[:keyLen]...), nil
	}
	hdrLen := spec.HeaderBeforeLen + spec.LengthFieldLen
	if len(raw) < hdrLen {
		return nil, fmt.Errorf("opaque NLRI shorter than header (%d < %d)", len(raw), hdrLen)
	}
	var payloadLen int
	if spec.LengthFieldLen == 1 {
		payloadLen = int(raw[spec.HeaderBeforeLen])
	} else {
		payloadLen = int(binary.BigEndian.Uint16(raw[spec.HeaderBeforeLen : spec.HeaderBeforeLen+2]))
	}
	totalLen := hdrLen + payloadLen
	if totalLen != len(raw) {
		return nil, fmt.Errorf("opaque NLRI length field claims %d bytes, got %d", totalLen, len(raw))
	}
	if spec.HasRD && spec.RDOffset+8 > len(raw) {
		return nil, fmt.Errorf("opaque NLRI length %d too short for RD at offset %d", len(raw), spec.RDOffset)
	}
	if spec.KeyBytes == 0 {
		return append([]byte(nil), raw...), nil
	}
	if len(raw) < spec.KeyBytes {
		return nil, fmt.Errorf("opaque NLRI length %d shorter than key_bytes %d", len(raw), spec.KeyBytes)
	}
	key := make([]byte, 0, spec.KeyBytes-spec.LengthFieldLen)
	key = append(key, raw[:spec.HeaderBeforeLen]...)
	key = append(key, raw[hdrLen:spec.KeyBytes]...)
	return key, nil
}

type opaqueCodeKey struct {
	afi  uint16
	safi uint8
}

var (
	opaqueSpecMu     sync.RWMutex
	opaqueSpecByName = make(map[Family]OpaqueFamilySpec)
	opaqueSpecByCode = make(map[opaqueCodeKey]Family)
)

// RegisterOpaqueFamily registers spec in Vinbero's process-wide family table.
// Re-registering an identical spec is idempotent; conflicting specs fail closed.
//
// This table alone does not make a BGP session carry the family: GoBGP also
// needs it before the session starts, which gobgp.RegisterOpaqueFamily or
// GlobalConfig.OpaqueFamilies does together with this registration. A family
// registered here only, or after the session started, is listed as
// deliverable and fails every full snapshot (see DeliverableFamilies).
func RegisterOpaqueFamily(spec OpaqueFamilySpec) error {
	if err := ValidateOpaqueFamilySpec(spec); err != nil {
		return err
	}
	code := opaqueCodeKey{afi: spec.AFI, safi: spec.SAFI}

	opaqueSpecMu.Lock()
	defer opaqueSpecMu.Unlock()
	if cur, ok := opaqueSpecByName[spec.Name]; ok {
		if cur != spec {
			return fmt.Errorf("opaque family %q already registered with different spec", spec.Name)
		}
		return nil
	}
	if other, ok := opaqueSpecByCode[code]; ok && other != spec.Name {
		return fmt.Errorf("opaque family %q: AFI=%d SAFI=%d already registered as %q",
			spec.Name, spec.AFI, spec.SAFI, other)
	}
	opaqueSpecByName[spec.Name] = spec
	opaqueSpecByCode[code] = spec.Name
	return nil
}

// UnregisterOpaqueFamily removes a previously registered opaque family spec.
// A family must stay registered while a BGP session runs or a consumer names
// it; snapshots for that consumer fail afterwards.
func UnregisterOpaqueFamily(name Family) {
	opaqueSpecMu.Lock()
	defer opaqueSpecMu.Unlock()
	if cur, ok := opaqueSpecByName[name]; ok {
		delete(opaqueSpecByCode, opaqueCodeKey{afi: cur.AFI, safi: cur.SAFI})
		delete(opaqueSpecByName, name)
	}
}

// LookupOpaqueFamily returns the registered spec for name, if any.
func LookupOpaqueFamily(name Family) (OpaqueFamilySpec, bool) {
	opaqueSpecMu.RLock()
	defer opaqueSpecMu.RUnlock()
	spec, ok := opaqueSpecByName[name]
	return spec, ok
}

// LookupOpaqueFamilyCode returns the registered spec for (afi, safi), if any.
func LookupOpaqueFamilyCode(afi uint16, safi uint8) (OpaqueFamilySpec, bool) {
	opaqueSpecMu.RLock()
	defer opaqueSpecMu.RUnlock()
	name, ok := opaqueSpecByCode[opaqueCodeKey{afi: afi, safi: safi}]
	if !ok {
		return OpaqueFamilySpec{}, false
	}
	spec, ok := opaqueSpecByName[name]
	return spec, ok
}

// RegisteredOpaqueFamilies returns all registered opaque families sorted by name.
func RegisteredOpaqueFamilies() []OpaqueFamilySpec {
	opaqueSpecMu.RLock()
	defer opaqueSpecMu.RUnlock()
	out := make([]OpaqueFamilySpec, 0, len(opaqueSpecByName))
	for _, spec := range opaqueSpecByName {
		out = append(out, spec)
	}
	slices.SortFunc(out, func(a, b OpaqueFamilySpec) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out
}

// FrameOpaqueNLRI looks up name and frames raw into its canonical RouteKey.
func FrameOpaqueNLRI(name Family, raw []byte) ([]byte, error) {
	spec, ok := LookupOpaqueFamily(name)
	if !ok {
		return nil, fmt.Errorf("opaque family %q is not registered", name)
	}
	return FrameOpaqueBytes(spec, raw)
}
