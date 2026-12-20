package bpf

import (
	"testing"
)

func TestValidateSIDPrefix(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		ok     bool
	}{
		{"fc00:1::1/128", true},
		{"fc00:1::/48", true},
		{"fc00:1::1", true}, // a bare address is a /128, as buildLpmKeyV6 reads it
		{"::/0", true},
		{"0.0.0.0/0", false},
		{"10.0.0.0/24", false},
		{"10.0.0.1", false},
		{"::ffff:10.0.0.0/120", false},
		{"::ffff:0:0/96", false},
		{"fe80::1%eth0", false},
		{"", false},
		{"fc00::/129", false},
	} {
		err := ValidateSIDPrefix(tc.prefix)
		if (err == nil) != tc.ok {
			t.Errorf("ValidateSIDPrefix(%q) = %v, want ok=%v", tc.prefix, err, tc.ok)
		}
	}
}

// A listed key must read back to the same key, or the prefix List shows
// cannot be deleted or flushed. Keys from IPv4 text and from IPv4-mapped
// text (installed by earlier versions) both carry ::ffff: addresses.
func TestLpmKeyV6StringRoundTrip(t *testing.T) {
	for _, prefix := range []string{
		"fc00:1::1/128", "fc00:1::/48", "::/0",
		"0.0.0.0/0", "10.0.0.0/24", "10.0.0.1/32",
		"::ffff:10.0.0.0/120", "::ffff:0:0/96", "::ffff:10.0.0.1/128",
	} {
		key, err := buildLpmKeyV6(prefix)
		if err != nil {
			t.Fatalf("buildLpmKeyV6(%q): %v", prefix, err)
		}
		s := lpmKeyV6ToString(key)
		back, err := buildLpmKeyV6(s)
		if err != nil {
			t.Errorf("%q lists as %q, which does not parse: %v", prefix, s, err)
			continue
		}
		if *back != *key {
			t.Errorf("%q lists as %q, which reads back as %+v, want %+v", prefix, s, *back, *key)
		}
	}
}

// An install refuses an IPv4 or IPv4-mapped trigger prefix, whatever the
// writer; removal still reads them so an earlier version's entry can go.
func TestCreateSidFunctionRefusesNonIPv6Prefix(t *testing.T) {
	m := auxTestOps(t)
	entry := func() *SidFunctionEntry { return &SidFunctionEntry{Action: 1} }
	pluginOwner := AuxOwnerPluginTag(MapTypeEndpoint, 32)
	idx, err := m.AllocPluginAux(pluginOwner)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"0.0.0.0/0", "10.0.0.0/24", "::ffff:10.0.0.0/120"} {
		if err := m.CreateSidFunction(prefix, entry(), nil, OwnerRPC); err == nil {
			t.Errorf("CreateSidFunction(%q) succeeded", prefix)
		}
		if err := m.CreateSidFunctionWithAuxIndex(prefix, &SidFunctionEntry{Action: 32, AuxIndex: uint16(idx)}, pluginOwner, OwnerRPC); err == nil {
			t.Errorf("CreateSidFunctionWithAuxIndex(%q) succeeded", prefix)
		}
	}
	all, err := m.ListSidFunctions()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 0 {
		t.Fatalf("entries after refused installs: %v", all)
	}
	if err := m.CreateSidFunction("fc00:9::1/128", entry(), nil, OwnerRPC); err != nil {
		t.Fatalf("CreateSidFunction(IPv6): %v", err)
	}
}
