package sidhold

import "testing"

func TestIdentitiesAreDistinct(t *testing.T) {
	ids := []Identity{
		Anonymous,
		VRF("blue", 8),
		VRF("blue", 7),
		VRF("red", 8),
		EVPN("blue", 10, 17),
		EVPN("blue", 10, 23),
		EVPN("blue", 11, 17),
		EVPN("red", 10, 17),
		Plugin("plugin:v1:bundle=a", "sid", ""),
		Plugin("plugin:v1:bundle=a", "sid", "blue"),
		Plugin("plugin:v1:bundle=b", "sid", ""),
		// A separator inside a part must not make two parts read as one.
		Plugin("a", "b:c", ""),
		Plugin("a:b", "c", ""),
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
		{VRF("blue", 8), `vrf:"blue":8`},
		{EVPN("blue", 10, 17), `evpn:"blue":10:17`},
		{Plugin("plugin:v1:bundle=a", "sid", "blue"), `plugin:"plugin:v1:bundle=a":"sid":"blue"`},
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
		{VRF("caf\u00e9", 8), `vrf:"caf\u00e9":8`},
		{Plugin("o", "\U0001fae8", ""), `plugin:"o":"\U0001fae8":""`},
		{EVPN("x\xff", 1, 17), `evpn:"x\xff":1:17`},
	} {
		if string(tc.got) != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}
