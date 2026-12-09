package bgp_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// sliceSessionSpec is the RD-bearing, length-delimited layout of the
// slice_session_v4 example family (sdk/go/cplane/opaquecontroller):
//
//	[0] route type, [1] payload length, [2:10) RD, [10] prefix length,
//	[11:15) IPv4 prefix, [15] QFI, [16:20) session argument
//
// The destination key is the first 15 bytes minus the length field.
func sliceSessionSpec(name bgp.Family, afi uint16, safi uint8) bgp.OpaqueFamilySpec {
	return bgp.OpaqueFamilySpec{
		Name: name, AFI: afi, SAFI: safi,
		HeaderBeforeLen: 1, LengthFieldLen: 1, KeyBytes: 15,
		HasRD: true, RDOffset: 2,
	}
}

func sliceSessionNLRI(rd byte, prefix [4]byte, qfi byte, arg [4]byte) []byte {
	b := []byte{1, 18}
	b = append(b, 0, 0, 0, 0, 0, 0, 0, rd)
	b = append(b, 24)
	b = append(b, prefix[:]...)
	b = append(b, qfi)
	return append(b, arg[:]...)
}

func registerForTest(t *testing.T, spec bgp.OpaqueFamilySpec) {
	t.Helper()
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("RegisterOpaqueFamily(%+v): %v", spec, err)
	}
	t.Cleanup(func() { bgp.UnregisterOpaqueFamily(spec.Name) })
}

func TestValidateOpaqueFamilySpec(t *testing.T) {
	ok := bgp.OpaqueFamilySpec{Name: "test_validate", AFI: 1, SAFI: 220, FixedLen: 12}
	with := func(f func(*bgp.OpaqueFamilySpec)) bgp.OpaqueFamilySpec {
		s := ok
		f(&s)
		return s
	}
	tests := []struct {
		name    string
		spec    bgp.OpaqueFamilySpec
		wantErr string
	}{
		{"fixed-length family", ok, ""},
		{"slice session layout", sliceSessionSpec("test_validate", 1, 220), ""},
		{"name required", with(func(s *bgp.OpaqueFamilySpec) { s.Name = "" }), "name is required"},
		{"built-in name", with(func(s *bgp.OpaqueFamilySpec) { s.Name = "mup_ipv4" }), `"mup_ipv4": collides with a built-in family name`},
		{"zero AFI", with(func(s *bgp.OpaqueFamilySpec) { s.AFI = 0 }), "AFI and SAFI must be non-zero"},
		{"zero SAFI", with(func(s *bgp.OpaqueFamilySpec) { s.SAFI = 0 }), "AFI and SAFI must be non-zero"},
		{"built-in AFI/SAFI", with(func(s *bgp.OpaqueFamilySpec) { s.AFI, s.SAFI = 2, 85 }), "AFI=2 SAFI=85 collides with a built-in family"},
		{"same SAFI under another AFI is free", with(func(s *bgp.OpaqueFamilySpec) { s.AFI, s.SAFI = 25, 85 }), ""},

		{"negative fixed_len", with(func(s *bgp.OpaqueFamilySpec) { s.FixedLen = -1 }), "framing parameters must be non-negative"},
		{"negative key_bytes", with(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = -1 }), "framing parameters must be non-negative"},
		{"fixed_len at the 256-byte cap", with(func(s *bgp.OpaqueFamilySpec) { s.FixedLen = 256 }), ""},
		{"fixed_len above the cap", with(func(s *bgp.OpaqueFamilySpec) { s.FixedLen = 257 }), "framing length exceeds limit 256"},
		{"fixed_len with a length field", with(func(s *bgp.OpaqueFamilySpec) { s.LengthFieldLen = 1 }), "fixed_len cannot be combined with length-delimited framing"},
		{"fixed_len with a header", with(func(s *bgp.OpaqueFamilySpec) { s.HeaderBeforeLen = 1 }), "fixed_len cannot be combined with length-delimited framing"},
		{"key equal to fixed_len", with(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = 12 }), ""},
		{"key longer than fixed_len", with(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = 13 }), "key_bytes (13) exceeds fixed_len (12)"},
		{"neither fixed nor delimited", with(func(s *bgp.OpaqueFamilySpec) { s.FixedLen = 0 }), "length_field_len must be 1 or 2 when fixed_len is 0 (got 0)"},
		{"three-byte length field", with(func(s *bgp.OpaqueFamilySpec) { s.FixedLen, s.LengthFieldLen = 0, 3 }), "length_field_len must be 1 or 2 when fixed_len is 0 (got 3)"},
		{"two-byte length field", with(func(s *bgp.OpaqueFamilySpec) { s.FixedLen, s.LengthFieldLen = 0, 2 }), ""},
		{"key ends inside the length field", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.HasRD, s.KeyBytes = false, 1 }),
			"key_bytes (1) must be 0 or >= header+length (2) with non-empty key"},
		{"key of only the length field", bgp.OpaqueFamilySpec{Name: "test_validate", AFI: 1, SAFI: 220, LengthFieldLen: 2, KeyBytes: 2},
			"key_bytes (2) must be 0 or >= header+length (2) with non-empty key"},
		{"key of length field plus one byte", bgp.OpaqueFamilySpec{Name: "test_validate", AFI: 1, SAFI: 220, LengthFieldLen: 2, KeyBytes: 3}, ""},

		{"RD offset ignored without HasRD", with(func(s *bgp.OpaqueFamilySpec) { s.RDOffset = -4 }), ""},
		{"negative RD offset", with(func(s *bgp.OpaqueFamilySpec) { s.HasRD, s.RDOffset = true, -1 }), "rd_offset -1 must be in [0,248]"},
		{"RD offset past the cap", with(func(s *bgp.OpaqueFamilySpec) { s.HasRD, s.RDOffset = true, 249 }), "rd_offset 249 must be in [0,248]"},
		{"RD ends at fixed_len", with(func(s *bgp.OpaqueFamilySpec) { s.HasRD, s.RDOffset = true, 4 }), ""},
		{"RD past fixed_len", with(func(s *bgp.OpaqueFamilySpec) { s.HasRD, s.RDOffset = true, 5 }), "RD range [5:13) exceeds key/NLRI length 12"},
		{"RD past a fixed-length key", with(func(s *bgp.OpaqueFamilySpec) { s.HasRD, s.KeyBytes = true, 7 }), "RD range [0:8) exceeds key/NLRI length 7"},
		{"RD over the length field", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.RDOffset = 1 }), "RD range [1:9) overlaps length field [1:2)"},
		{"RD over the start of a two-byte length field",
			bgp.OpaqueFamilySpec{Name: "test_validate", AFI: 1, SAFI: 220, HeaderBeforeLen: 9, LengthFieldLen: 2, HasRD: true, RDOffset: 2},
			"RD range [2:10) overlaps length field [9:11)"},
		{"RD in the header before the length field",
			bgp.OpaqueFamilySpec{Name: "test_validate", AFI: 1, SAFI: 220, HeaderBeforeLen: 8, LengthFieldLen: 1, KeyBytes: 9, HasRD: true}, ""},
		{"RD right after the length field with no key limit", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = 0 }), ""},
		{"RD ends exactly at key_bytes", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = 10 }), ""},
		{"RD past key_bytes", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = 9 }), "RD range [2:10) exceeds key_bytes 9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := bgp.ValidateOpaqueFamilySpec(tc.spec)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateOpaqueFamilySpec(%+v): %v", tc.spec, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateOpaqueFamilySpec(%+v) = %v, want error containing %q", tc.spec, err, tc.wantErr)
			}
			if tc.spec.Name != "" && !strings.HasPrefix(err.Error(), fmt.Sprintf("opaque family %q: ", tc.spec.Name)) {
				t.Errorf("error %q does not lead with the family name", err)
			}
		})
	}
}

func sliceSessionSpecWith(f func(*bgp.OpaqueFamilySpec)) bgp.OpaqueFamilySpec {
	s := sliceSessionSpec("test_validate", 1, 220)
	f(&s)
	return s
}

// Every family GoBGP decodes natively would shadow an opaque registration,
// and GoBGP itself refuses to register one there, so Vinbero must reject the
// same (AFI, SAFI) pairs up front.
func TestValidateOpaqueFamilySpecRejectsEveryGoBGPBuiltin(t *testing.T) {
	if len(gobgppkt.AddressFamilyNameMap) == 0 {
		t.Fatal("GoBGP built-in family table is empty")
	}
	for fam, gobgpName := range gobgppkt.AddressFamilyNameMap {
		spec := bgp.OpaqueFamilySpec{Name: "test_collide", AFI: fam.Afi(), SAFI: fam.Safi(), FixedLen: 4}
		err := bgp.ValidateOpaqueFamilySpec(spec)
		want := fmt.Sprintf("AFI=%d SAFI=%d collides with a built-in family", fam.Afi(), fam.Safi())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s (AFI=%d SAFI=%d): ValidateOpaqueFamilySpec = %v, want %q", gobgpName, fam.Afi(), fam.Safi(), err, want)
		}
	}
}

// pkg/bgp/gobgp registers the same framing parameters with GoBGP's framer, so
// the two must accept the same specs. Vinbero additionally caps each length
// at MaxOpaqueNLRIBytes (256); GoBGP's own cap is higher.
func TestValidateOpaqueFamilySpecAgreesWithGoBGPFramer(t *testing.T) {
	fixed := []int{-1, 0, 1, 4, 20, 256, 257}
	header := []int{-1, 0, 1, 2, 256, 257}
	lenField := []int{-1, 0, 1, 2, 3}
	keys := []int{-1, 0, 1, 2, 3, 4, 5, 20, 21, 256, 257}
	for _, fl := range fixed {
		for _, hb := range header {
			for _, lf := range lenField {
				for _, kb := range keys {
					spec := bgp.OpaqueFamilySpec{
						Name: "test_grid", AFI: 65000, SAFI: 1,
						FixedLen: fl, HeaderBeforeLen: hb, LengthFieldLen: lf, KeyBytes: kb,
					}
					_, gerr := gobgppkt.NewOpaqueFramer(gobgppkt.OpaqueFramingSpec{
						FixedLen: fl, HeaderBeforeLen: hb, LengthFieldLen: lf, KeyBytes: kb,
					})
					wantOK := gerr == nil && fl <= 256 && hb <= 256 && kb <= 256
					verr := bgp.ValidateOpaqueFamilySpec(spec)
					if (verr == nil) != wantOK {
						t.Errorf("fixed=%d header=%d lenfield=%d key=%d: vinbero err=%v, gobgp err=%v, want ok=%v",
							fl, hb, lf, kb, verr, gerr, wantOK)
					}
				}
			}
		}
	}
}

// FrameOpaqueBytes is what the control plane uses to accept a plugin's NLRI
// and derive its RouteKey before GoBGP frames the same bytes, so for the same
// spec both must agree on which buffers hold exactly one NLRI and on the key.
func TestFrameOpaqueBytesAgreesWithGoBGPFramer(t *testing.T) {
	specs := []bgp.OpaqueFamilySpec{
		{FixedLen: 4},
		{FixedLen: 6, KeyBytes: 2},
		{LengthFieldLen: 1},
		{HeaderBeforeLen: 1, LengthFieldLen: 1},
		{HeaderBeforeLen: 1, LengthFieldLen: 1, KeyBytes: 4},
		{HeaderBeforeLen: 2, LengthFieldLen: 2, KeyBytes: 6},
		{LengthFieldLen: 2, KeyBytes: 3},
	}
	for _, spec := range specs {
		framer, err := gobgppkt.NewOpaqueFramer(gobgppkt.OpaqueFramingSpec{
			FixedLen: spec.FixedLen, HeaderBeforeLen: spec.HeaderBeforeLen,
			LengthFieldLen: spec.LengthFieldLen, KeyBytes: spec.KeyBytes,
		})
		if err != nil {
			t.Fatalf("NewOpaqueFramer(%+v): %v", spec, err)
		}
		for _, raw := range framingInputs(spec) {
			gotKey, verr := bgp.FrameOpaqueBytes(spec, raw)
			n, wantKey, gerr := framer.FrameNLRI(raw)
			wantOK := gerr == nil && n == len(raw) && len(raw) > 0
			if (verr == nil) != wantOK {
				t.Errorf("spec %+v raw %x: vinbero err=%v; gobgp framed %d bytes, err=%v", spec, raw, verr, n, gerr)
				continue
			}
			if wantOK && !bytes.Equal(gotKey, wantKey) {
				t.Errorf("spec %+v raw %x: key %x, gobgp key %x", spec, raw, gotKey, wantKey)
			}
		}
	}
}

// framingInputs returns buffers of 0..12 bytes for spec. For a
// length-delimited spec each length is tried with the length field set to
// the matching payload length and to values one off either side, plus 0 and
// all-ones.
func framingInputs(spec bgp.OpaqueFamilySpec) [][]byte {
	var out [][]byte
	hdr := spec.HeaderBeforeLen + spec.LengthFieldLen
	for n := 0; n <= 12; n++ {
		body := make([]byte, n)
		for i := range body {
			body[i] = byte(0x10 + i)
		}
		if spec.FixedLen > 0 || n < hdr {
			out = append(out, body)
			continue
		}
		payload := n - hdr
		for _, claim := range []int{payload, payload - 1, payload + 1, 0, 0xFFFF} {
			if claim < 0 {
				continue
			}
			b := slices.Clone(body)
			if spec.LengthFieldLen == 1 {
				b[spec.HeaderBeforeLen] = byte(claim)
			} else {
				b[spec.HeaderBeforeLen] = byte(claim >> 8)
				b[spec.HeaderBeforeLen+1] = byte(claim)
			}
			out = append(out, b)
		}
	}
	return out
}

func TestFrameOpaqueBytes(t *testing.T) {
	session := sliceSessionSpec("test_frame", 1, 220)
	full := sliceSessionNLRI(7, [4]byte{10, 1, 2, 0}, 9, [4]byte{0, 0, 0, 42})
	sessionKey := append([]byte{1}, full[2:15]...)
	keyOnly := append([]byte{1, 13}, full[2:15]...)
	otherQFI := sliceSessionNLRI(7, [4]byte{10, 1, 2, 0}, 5, [4]byte{0, 0, 0, 43})
	otherRD := sliceSessionNLRI(8, [4]byte{10, 1, 2, 0}, 9, [4]byte{0, 0, 0, 42})
	longer := append(slices.Clone(full), 0xEE, 0xEE)
	longer[1] = 20

	twoByte := bgp.OpaqueFamilySpec{LengthFieldLen: 2}
	atCap := make([]byte, 256)
	atCap[0], atCap[1] = 0x00, 0xFE
	over := make([]byte, 257)
	over[0], over[1] = 0x00, 0xFF

	tests := []struct {
		name    string
		spec    bgp.OpaqueFamilySpec
		raw     []byte
		wantKey []byte
		wantErr string
	}{
		{"slice session key skips the length field", session, full, sessionKey, ""},
		{"key-only withdraw NLRI yields the same key", session, keyOnly, sessionKey, ""},
		{"non-key fields do not change the key", session, otherQFI, sessionKey, ""},
		{"optional trailing extension does not change the key", session, longer, sessionKey, ""},
		{"RD is part of the key", session, otherRD, append([]byte{1}, otherRD[2:15]...), ""},
		{"whole NLRI is the key when key_bytes is 0", bgp.OpaqueFamilySpec{HeaderBeforeLen: 1, LengthFieldLen: 1},
			[]byte{3, 2, 0xAA, 0xBB}, []byte{3, 2, 0xAA, 0xBB}, ""},
		{"fixed-length key prefix", bgp.OpaqueFamilySpec{FixedLen: 4, KeyBytes: 2}, []byte{1, 2, 3, 4}, []byte{1, 2}, ""},
		{"two-byte length field is big-endian", twoByte, []byte{0x00, 0x02, 0xAA, 0xBB}, []byte{0x00, 0x02, 0xAA, 0xBB}, ""},
		{"NLRI at the 256-byte cap", twoByte, atCap, atCap, ""},

		{"empty", session, nil, nil, "opaque NLRI is empty"},
		{"over the 256-byte cap", twoByte, over, nil, "opaque NLRI length 257 exceeds limit 256"},
		{"little-endian length is wrong", twoByte, []byte{0x02, 0x00, 0xAA, 0xBB}, nil, "length field claims 514 bytes, got 4"},
		{"fixed length too short", bgp.OpaqueFamilySpec{FixedLen: 4}, []byte{1, 2, 3}, nil, "opaque NLRI length 3 does not match fixed_len 4"},
		{"fixed length too long", bgp.OpaqueFamilySpec{FixedLen: 4}, []byte{1, 2, 3, 4, 5}, nil, "opaque NLRI length 5 does not match fixed_len 4"},
		{"header cut short", session, []byte{1}, nil, "opaque NLRI shorter than header (1 < 2)"},
		{"payload shorter than claimed", session, full[:19], nil, "length field claims 20 bytes, got 19"},
		{"trailing bytes after the NLRI", session, append(slices.Clone(full), 0), nil, "length field claims 20 bytes, got 21"},
		{"too short to hold the RD", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.KeyBytes = 0 }),
			[]byte{1, 4, 0, 0, 0, 0}, nil, "opaque NLRI length 6 too short for RD at offset 2"},
		{"shorter than key_bytes", sliceSessionSpecWith(func(s *bgp.OpaqueFamilySpec) { s.HasRD = false }),
			[]byte{1, 3, 0xA, 0xB, 0xC}, nil, "opaque NLRI length 5 shorter than key_bytes 15"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bgp.FrameOpaqueBytes(tc.spec, tc.raw)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("FrameOpaqueBytes = (%x, %v), want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("FrameOpaqueBytes(%x): %v", tc.raw, err)
			}
			if !bytes.Equal(got, tc.wantKey) {
				t.Errorf("FrameOpaqueBytes(%x) = %x, want %x", tc.raw, got, tc.wantKey)
			}
		})
	}
}

// The key is stored by the RIB and the lease; it must not alias the caller's
// buffer, which the caller may reuse.
func TestFrameOpaqueBytesKeyDoesNotAliasInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec bgp.OpaqueFamilySpec
		raw  []byte
	}{
		{"fixed, whole NLRI", bgp.OpaqueFamilySpec{FixedLen: 3}, []byte{1, 2, 3}},
		{"fixed, key prefix", bgp.OpaqueFamilySpec{FixedLen: 3, KeyBytes: 2}, []byte{1, 2, 3}},
		{"delimited, whole NLRI", bgp.OpaqueFamilySpec{LengthFieldLen: 1}, []byte{2, 1, 2}},
		{"delimited, key prefix", bgp.OpaqueFamilySpec{HeaderBeforeLen: 1, LengthFieldLen: 1, KeyBytes: 3}, []byte{9, 2, 1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := bgp.FrameOpaqueBytes(tc.spec, tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			want := slices.Clone(key)
			for i := range tc.raw {
				tc.raw[i] ^= 0xFF
			}
			if !bytes.Equal(key, want) {
				t.Errorf("key changed from %x to %x when the input buffer was overwritten", want, key)
			}
		})
	}
}

func TestOpaqueRouteKey(t *testing.T) {
	r := bgp.OpaqueRoute{
		Family:   "test_key",
		NLRI:     []byte{1, 2, 3, 4},
		RouteKey: []byte{0x01, 0xAB, 0x00, 0xFF},
		RD:       "65000:7",
		NextHop:  "2001:db8::1",
		SRv6SID:  "fc00:0:1::",
	}
	want := bgp.RouteKey{Family: "test_key", RD: "65000:7", OpaqueKey: "01ab00ff"}
	if got := r.Key(); got != want {
		t.Fatalf("Key() = %+v, want %+v", got, want)
	}
	other := r
	other.NLRI = []byte{9, 9, 9, 9}
	other.NextHop = "2001:db8::2"
	if other.Key() != r.Key() {
		t.Errorf("non-key NLRI bytes or attributes changed the withdrawal key")
	}
	if (bgp.OpaqueRoute{Family: "test_key"}).Key().OpaqueKey != "" {
		t.Errorf("an empty RouteKey must encode as the empty string")
	}
}

func TestOpaqueFamilyRegistry(t *testing.T) {
	spec := sliceSessionSpec("test_registry", 65001, 10)

	if _, ok := bgp.LookupOpaqueFamily(spec.Name); ok {
		t.Fatalf("%q registered before the test", spec.Name)
	}
	if spec.Name.Valid() {
		t.Fatalf("%q is Valid before registration", spec.Name)
	}
	if _, err := bgp.FrameOpaqueNLRI(spec.Name, sliceSessionNLRI(1, [4]byte{}, 0, [4]byte{})); err == nil ||
		!strings.Contains(err.Error(), `opaque family "test_registry" is not registered`) {
		t.Fatalf("FrameOpaqueNLRI before registration = %v, want not-registered error", err)
	}

	registerForTest(t, spec)

	if got, ok := bgp.LookupOpaqueFamily(spec.Name); !ok || got != spec {
		t.Errorf("LookupOpaqueFamily = (%+v, %v), want the registered spec", got, ok)
	}
	if got, ok := bgp.LookupOpaqueFamilyCode(65001, 10); !ok || got != spec {
		t.Errorf("LookupOpaqueFamilyCode = (%+v, %v), want the registered spec", got, ok)
	}
	if _, ok := bgp.LookupOpaqueFamilyCode(65001, 11); ok {
		t.Error("LookupOpaqueFamilyCode matched a different SAFI")
	}
	if _, ok := bgp.LookupOpaqueFamilyCode(65002, 10); ok {
		t.Error("LookupOpaqueFamilyCode matched a different AFI")
	}
	if f, err := bgp.ParseFamily("test_registry"); err != nil || f != spec.Name {
		t.Errorf("ParseFamily of a registered opaque family = (%q, %v)", f, err)
	}
	if bgp.IsBuiltinFamily(spec.Name) {
		t.Error("a registered opaque family must not report as built-in")
	}
	nlri := sliceSessionNLRI(3, [4]byte{10, 0, 0, 0}, 1, [4]byte{})
	if key, err := bgp.FrameOpaqueNLRI(spec.Name, nlri); err != nil || !bytes.Equal(key, append([]byte{1}, nlri[2:15]...)) {
		t.Errorf("FrameOpaqueNLRI = (%x, %v), want the slice-session key", key, err)
	}

	// Registration is idempotent for the identical spec and fails closed for
	// any conflicting one.
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		t.Errorf("re-registering the identical spec: %v", err)
	}
	changed := spec
	changed.KeyBytes = 12
	if err := bgp.RegisterOpaqueFamily(changed); err == nil ||
		!strings.Contains(err.Error(), `opaque family "test_registry" already registered with different spec`) {
		t.Errorf("re-registering with a different spec = %v, want conflict", err)
	}
	if got, _ := bgp.LookupOpaqueFamily(spec.Name); got != spec {
		t.Errorf("a rejected re-registration replaced the spec with %+v", got)
	}
	squatter := spec
	squatter.Name = "test_registry_squatter"
	if err := bgp.RegisterOpaqueFamily(squatter); err == nil ||
		!strings.Contains(err.Error(), `AFI=65001 SAFI=10 already registered as "test_registry"`) {
		bgp.UnregisterOpaqueFamily(squatter.Name)
		t.Errorf("registering another name on a taken AFI/SAFI = %v, want conflict", err)
	}
	if _, ok := bgp.LookupOpaqueFamily(squatter.Name); ok {
		t.Error("a rejected registration left its name behind")
	}
	invalid := bgp.OpaqueFamilySpec{Name: "test_registry_invalid", AFI: 65001, SAFI: 12}
	if err := bgp.RegisterOpaqueFamily(invalid); err == nil {
		bgp.UnregisterOpaqueFamily(invalid.Name)
		t.Error("RegisterOpaqueFamily accepted a spec with no framing")
	}
	if _, ok := bgp.LookupOpaqueFamily(invalid.Name); ok {
		t.Error("an invalid spec was registered")
	}

	// Unregistering an unknown name leaves existing entries alone.
	bgp.UnregisterOpaqueFamily("test_registry_unknown")
	if _, ok := bgp.LookupOpaqueFamilyCode(65001, 10); !ok {
		t.Error("unregistering an unknown name removed another family's code")
	}

	// Unregistering frees both the name and the code.
	bgp.UnregisterOpaqueFamily(spec.Name)
	if _, ok := bgp.LookupOpaqueFamily(spec.Name); ok {
		t.Error("name still registered after UnregisterOpaqueFamily")
	}
	if _, ok := bgp.LookupOpaqueFamilyCode(65001, 10); ok {
		t.Error("code still registered after UnregisterOpaqueFamily")
	}
	if _, err := bgp.ParseFamily("test_registry"); err == nil {
		t.Error("ParseFamily still accepts an unregistered opaque family")
	}
	registerForTest(t, squatter)
	if got, ok := bgp.LookupOpaqueFamilyCode(65001, 10); !ok || got.Name != squatter.Name {
		t.Errorf("freed AFI/SAFI not reusable: LookupOpaqueFamilyCode = (%+v, %v)", got, ok)
	}
}

// RegisteredOpaqueFamilies promises the families "sorted by name", and only
// that: names are unique, so no other field is a sort key.
//
// The registry is a map, and Go starts every iteration over it at a random
// slot, so the order the function collects entries in changes from call to
// call and can happen to be sorted already. A missing or broken sort then
// passes one read by chance (with three entries in one 8-slot map group,
// one read in eight). Hence sixteen entries, which takes the map past one
// group and the sort past its insertion-sort cutoff, inserted in an order
// that is neither sorted nor reverse-sorted, with AFI/SAFI ascending in
// reverse name order and fixed_len scrambled, read 32 times.
func TestRegisteredOpaqueFamiliesSortedByName(t *testing.T) {
	// Byte-wise order, which is what ordering Go strings by name gives:
	// digits, then upper case, then '_', then lower case; a prefix sorts
	// before its extensions.
	byName := []bgp.Family{
		"test_order_0", "test_order_9", "test_order_A", "test_order_Z",
		"test_order__", "test_order_a", "test_order_a0", "test_order_a_",
		"test_order_aa", "test_order_ab", "test_order_b", "test_order_ba",
		"test_order_m", "test_order_y", "test_order_z", "test_order_zz",
	}
	if !slices.IsSorted(byName) {
		t.Fatal("expected order is not byte-wise sorted")
	}
	insertion := []int{9, 2, 14, 0, 11, 5, 15, 7, 3, 12, 1, 8, 13, 6, 10, 4}
	if slices.IsSorted(insertion) || slices.IsSortedFunc(insertion, func(a, b int) int { return b - a }) {
		t.Fatal("insertion order must be neither sorted nor reverse-sorted")
	}

	want := make([]bgp.OpaqueFamilySpec, len(byName))
	for rank, name := range byName {
		rev := len(byName) - 1 - rank
		want[rank] = bgp.OpaqueFamilySpec{
			Name:     name,
			AFI:      uint16(65010 + rev/4),
			SAFI:     uint8(1 + rev),
			FixedLen: 4 + (rank*5)%len(byName),
		}
	}
	for _, rank := range insertion {
		registerForTest(t, want[rank])
	}

	byNameCmp := func(a, b bgp.OpaqueFamilySpec) int { return strings.Compare(string(a.Name), string(b.Name)) }
	for read := range 32 {
		all := bgp.RegisteredOpaqueFamilies()
		if !slices.IsSortedFunc(all, byNameCmp) {
			t.Fatalf("read %d: RegisteredOpaqueFamilies not sorted by name: %v", read, familyNames(all))
		}
		var got []bgp.OpaqueFamilySpec
		for _, s := range all {
			if strings.HasPrefix(string(s.Name), "test_order_") {
				got = append(got, s)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("read %d: listed %v, want %v", read, familyNames(got), familyNames(want))
		}
	}
}

func familyNames(specs []bgp.OpaqueFamilySpec) []bgp.Family {
	names := make([]bgp.Family, len(specs))
	for i, s := range specs {
		names[i] = s.Name
	}
	return names
}

// The registry is process-wide and written while plugins load. When several
// callers race to claim one AFI/SAFI under different names, exactly one must
// win and every reader must see a consistent name<->code mapping.
func TestOpaqueFamilyRegistryConcurrentClaims(t *testing.T) {
	const contenders = 16
	const afi, safi = 65004, 1
	specs := make([]bgp.OpaqueFamilySpec, contenders)
	for i := range specs {
		specs[i] = bgp.OpaqueFamilySpec{Name: bgp.Family(fmt.Sprintf("test_race_%02d", i)), AFI: afi, SAFI: safi, FixedLen: 8}
		name := specs[i].Name
		t.Cleanup(func() { bgp.UnregisterOpaqueFamily(name) })
	}
	shared := bgp.OpaqueFamilySpec{Name: "test_race_shared", AFI: afi, SAFI: safi + 1, FixedLen: 8}
	t.Cleanup(func() { bgp.UnregisterOpaqueFamily(shared.Name) })

	start := make(chan struct{})
	errs := make([]error, contenders)
	sharedErrs := make([]error, contenders)
	var wg sync.WaitGroup
	for i := range contenders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = bgp.RegisterOpaqueFamily(specs[i])
			sharedErrs[i] = bgp.RegisterOpaqueFamily(shared)
			if got, ok := bgp.LookupOpaqueFamilyCode(afi, safi); ok {
				if back, ok := bgp.LookupOpaqueFamily(got.Name); !ok || back != got {
					t.Errorf("code maps to %q but the name lookup gave (%+v, %v)", got.Name, back, ok)
				}
			}
			_ = bgp.RegisteredOpaqueFamilies()
			if sharedErrs[i] == nil {
				if _, err := bgp.FrameOpaqueNLRI(shared.Name, make([]byte, 8)); err != nil {
					t.Errorf("FrameOpaqueNLRI after registering %q: %v", shared.Name, err)
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	var winner bgp.Family
	for i, err := range errs {
		if err != nil {
			continue
		}
		if winner != "" {
			t.Fatalf("both %q and %q claimed AFI=%d SAFI=%d", winner, specs[i].Name, afi, safi)
		}
		winner = specs[i].Name
	}
	if winner == "" {
		t.Fatal("no contender registered the free AFI/SAFI")
	}
	if got, ok := bgp.LookupOpaqueFamilyCode(afi, safi); !ok || got.Name != winner {
		t.Errorf("LookupOpaqueFamilyCode = (%+v, %v), want the winner %q", got, ok, winner)
	}
	for _, s := range specs {
		if _, ok := bgp.LookupOpaqueFamily(s.Name); ok != (s.Name == winner) {
			t.Errorf("%q registered=%v, winner is %q", s.Name, ok, winner)
		}
	}
	for i, err := range sharedErrs {
		if err != nil {
			t.Errorf("goroutine %d: idempotent registration of the same spec failed: %v", i, err)
		}
	}
}
