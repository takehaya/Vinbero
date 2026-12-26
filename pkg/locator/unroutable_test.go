package locator

import (
	"net/netip"
	"testing"
)

const unroutableWarning = "the locator prefix holds addresses that peers do not route to"

// A locator whose prefix holds loopback, link-local or multicast addresses
// is registered with a warning; a global unicast one, ULA included, gets
// none.
func TestAddWarnsAboutAnUnroutableLocatorPrefix(t *testing.T) {
	cases := []struct {
		prefix string
		kind   string // empty: no warning
	}{
		{"fd00:aaaa::/32", ""},
		{"2001:db8::/32", ""},
		{"::/32", "unspecified or loopback"},
		{"fe80:1::/32", "link-local"},
		{"ff0e:1::/32", "multicast"},
	}
	for _, tc := range cases {
		t.Run(tc.prefix, func(t *testing.T) {
			m, logs := observedManager()
			loc := outerLocator()
			loc.Prefix = netip.MustParsePrefix(tc.prefix)
			if err := m.Add(loc); err != nil {
				t.Fatalf("Add(%s): %v", tc.prefix, err)
			}
			got := warnings(logs, unroutableWarning)
			if tc.kind == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected warning %v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one warning, logs %v", logs.All())
			}
			kinds, _ := got[0].ContextMap()["kinds"].([]interface{})
			if len(kinds) != 1 || kinds[0] != tc.kind {
				t.Fatalf("kinds = %v, want [%s]", kinds, tc.kind)
			}
		})
	}
}
