package sidhold

import "testing"

func TestIdentitiesAreDistinct(t *testing.T) {
	blue := VRFRef{Name: "blue", ID: 3, Saved: true}
	ids := []Identity{
		Anonymous,
		VRF(blue, 8),
		VRF(blue, 7),
		VRF(VRFRef{Name: "red", ID: 3, Saved: true}, 8),
		// blue deleted and made again: same name, another vrf_id.
		VRF(VRFRef{Name: "blue", ID: 4, Saved: true}, 8),
		EVPN(blue, 10, 17),
		EVPN(blue, 10, 23),
		EVPN(blue, 11, 17),
		EVPN(VRFRef{Name: "blue", ID: 4, Saved: true}, 10, 17),
		Plugin("plugin:v1:bundle=a", "sid", VRFRef{}),
		Plugin("plugin:v1:bundle=a", "sid", blue),
		Plugin("plugin:v1:bundle=a", "sid", VRFRef{Name: "blue", ID: 4, Saved: true}),
		Plugin("plugin:v1:bundle=b", "sid", VRFRef{}),
		// The global VRF (id 0) is a VRF, not the absence of one.
		Plugin("plugin:v1:bundle=a", "sid", VRFRef{Name: "global", Saved: true}),
		// A separator inside a part must not make two parts read as one.
		Plugin("a", "b:c", VRFRef{}),
		Plugin("a:b", "c", VRFRef{}),
		Plugin("a", "b", VRFRef{Name: "-", Saved: true}),
		Operator("00"),
		Operator("01"),
	}
	seen := make(map[Identity]int, len(ids))
	for i, id := range ids {
		if j, ok := seen[id]; ok {
			t.Fatalf("identities %d and %d are both %q", j, i, id)
		}
		seen[id] = i
	}
}

func TestIdentitiesAreStable(t *testing.T) {
	for _, tc := range []struct {
		got  Identity
		want string
	}{
		{VRF(VRFRef{Name: "blue", ID: 3, Saved: true}, 8), `vrf:"blue"#3:8`},
		{EVPN(VRFRef{Name: "blue", ID: 3, Saved: true}, 10, 17), `evpn:"blue"#3:10:17`},
		{Plugin("plugin:v1:bundle=a", "sid", VRFRef{Name: "blue", ID: 3, Saved: true}), `plugin:"plugin:v1:bundle=a":"sid":"blue"#3`},
		{Plugin("plugin:v1:bundle=a", "sid", VRFRef{}), `plugin:"plugin:v1:bundle=a":"sid":-`},
		{Operator("ab"), `rpc:ab`},
	} {
		if string(tc.got) != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

// Non-ASCII names are escaped the same way whatever Unicode version the Go
// release knows: every rune above ASCII is escaped, so a code point that a
// later release learns to print does not change an identity. U+1FAE8 was
// assigned after U+00E9 by many years; both are escaped.
func TestIdentitiesEscapeNonASCII(t *testing.T) {
	for _, tc := range []struct {
		got  Identity
		want string
	}{
		{VRF(VRFRef{Name: "caf\u00e9", ID: 1, Saved: true}, 8), `vrf:"caf\u00e9"#1:8`},
		{Plugin("o", "\U0001fae8", VRFRef{}), `plugin:"o":"\U0001fae8":-`},
		{EVPN(VRFRef{Name: "x\xff", ID: 1, Saved: true}, 1, 17), `evpn:"x\xff"#1:1:17`},
	} {
		if string(tc.got) != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

// Every identity is printable ASCII, whatever the names in it.
func TestIdentitiesAreASCII(t *testing.T) {
	odd := "caf\u00e9\U0001fae8\x00\xff\"\n"
	for _, id := range []Identity{
		VRF(VRFRef{Name: odd, ID: 1, Saved: true}, 8),
		EVPN(VRFRef{Name: odd, ID: 1, Saved: true}, 1, 17),
		Plugin(odd, odd, VRFRef{Name: odd, ID: 1, Saved: true}),
	} {
		for i := 0; i < len(id); i++ {
			if id[i] < 0x20 || id[i] > 0x7e {
				t.Errorf("%q: byte %d is 0x%02x", id, i, id[i])
			}
		}
	}
}

// A VRF whose vrf_id is not on disk makes every identity naming it Unknown,
// distinct from every other identity; no VRF (the zero VRFRef) is not
// unsaved.
func TestUnsavedVRFIsUnknown(t *testing.T) {
	unsaved := VRFRef{Name: "blue", ID: 3}
	for _, id := range []Identity{
		VRF(unsaved, 8),
		EVPN(unsaved, 10, 17),
		Plugin("o", "n", unsaved),
		VRF(VRFRef{Name: "blue"}, 8),
	} {
		if id != Unknown {
			t.Errorf("got %q, want Unknown", id)
		}
	}
	if got := Plugin("o", "n", VRFRef{}); got == Unknown {
		t.Error("a plugin SID with no decap VRF is Unknown")
	}
	if Unknown == Anonymous || VRF(VRFRef{Name: "unknown", ID: 1, Saved: true}, 8) == Unknown {
		t.Error("Unknown collides with another identity")
	}
}
