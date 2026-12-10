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
