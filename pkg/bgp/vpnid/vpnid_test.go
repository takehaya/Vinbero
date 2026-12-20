package vpnid

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		in, canonical string
		rd, rt        [8]byte
	}{
		{"65000:100", "65000:100", [8]byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 100}, [8]byte{0, 2, 0xfd, 0xe8, 0, 0, 0, 100}},
		{"065000:0001", "65000:1", [8]byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 1}, [8]byte{0, 2, 0xfd, 0xe8, 0, 0, 0, 1}},
		{"65535:4294967295", "65535:4294967295", [8]byte{0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [8]byte{0, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		{"65536:65535", "65536:65535", [8]byte{0, 2, 0, 1, 0, 0, 0xff, 0xff}, [8]byte{2, 2, 0, 1, 0, 0, 0xff, 0xff}},
		{"70000:100", "70000:100", [8]byte{0, 2, 0, 1, 0x11, 0x70, 0, 100}, [8]byte{2, 2, 0, 1, 0x11, 0x70, 0, 100}},
		{"1.4464:100", "70000:100", [8]byte{0, 2, 0, 1, 0x11, 0x70, 0, 100}, [8]byte{2, 2, 0, 1, 0x11, 0x70, 0, 100}},
		{"4294967295:1", "4294967295:1", [8]byte{0, 2, 0xff, 0xff, 0xff, 0xff, 0, 1}, [8]byte{2, 2, 0xff, 0xff, 0xff, 0xff, 0, 1}},
		// A 4-octet AS value whose AS fits 2 octets is not the 2-octet one.
		{"0.65000:100", "0.65000:100", [8]byte{0, 2, 0, 0, 0xfd, 0xe8, 0, 100}, [8]byte{2, 2, 0, 0, 0xfd, 0xe8, 0, 100}},
		{"192.0.2.1:65535", "192.0.2.1:65535", [8]byte{0, 1, 192, 0, 2, 1, 0xff, 0xff}, [8]byte{1, 2, 192, 0, 2, 1, 0xff, 0xff}},
	} {
		id, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		if got := id.String(); got != tc.canonical {
			t.Errorf("Parse(%q).String() = %q, want %q", tc.in, got, tc.canonical)
		}
		if got := id.RouteDistinguisher(); got != tc.rd {
			t.Errorf("Parse(%q).RouteDistinguisher() = %x, want %x", tc.in, got, tc.rd)
		}
		if got := id.RouteTarget(); got != tc.rt {
			t.Errorf("Parse(%q).RouteTarget() = %x, want %x", tc.in, got, tc.rt)
		}
		if again, err := Parse(id.String()); err != nil || again != id {
			t.Errorf("the canonical form %q parses to (%v, %v), want %v", id, again, err, id)
		}
	}
}

func TestParse_Refuses(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "want AS:value",
		"65000":                "want AS:value",
		":1":                   "not a decimal number",
		"65000:":               "not a decimal number",
		"65000:-1":             "not a decimal number",
		"+65000:1":             "not a decimal number",
		"65000:x":              "not a decimal number",
		"not-an-rt:1":          "not a decimal number",
		"65000:4294967296":     "larger than 4294967295",
		"4294967296:1":         "larger than 4294967295",
		"65536:65536":          "larger than 65535",
		"1.65536:1":            "larger than 65535",
		"1.4464:70000":         "larger than 65535",
		"192.0.2.1:65536":      "larger than 65535",
		"192.0.2:1":            "not an IPv4 address",
		"192.0.2.256:1":        "not an IPv4 address",
		"2001:db8::1:100":      "IPv6",
		"::ffff:192.0.2.1:100": "IPv6",
	} {
		if id, err := Parse(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) = (%v, %v), want an error with %q", in, id, err, want)
		}
		if got := Canonical(in); got != in {
			t.Errorf("Canonical(%q) = %q, want it unchanged", in, got)
		}
	}
}
