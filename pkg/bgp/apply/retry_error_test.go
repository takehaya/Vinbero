package apply

import (
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A TrackedWriteError is what a retrying caller logs and counts, so each count
// must appear under its own label; swapping the fields would miscount the
// retry without failing anything else.
func TestTrackedWriteError_Error(t *testing.T) {
	e := &TrackedWriteError{VPN: 3, MUP: 5, EVPN: 7, Unicast: 11}
	if got, want := e.Failed(), 26; got != want {
		t.Errorf("Failed() = %d, want %d", got, want)
	}
	msg := e.Error()
	for _, want := range []string{"3 VPN", "5 MUP", "7 EVPN", "11 unicast"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, want it to contain %q", msg, want)
		}
	}
}

// An UnwrittenRoutesError names the count and the family: the caller retries by
// replaying exactly that family, so a wrong family means replaying the wrong
// rib.
func TestUnwrittenRoutesError_Error(t *testing.T) {
	e := &UnwrittenRoutesError{Family: bgp.FamilyEVPN, Routes: 4}
	msg := e.Error()
	for _, want := range []string{"4", string(bgp.FamilyEVPN)} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, want it to contain %q", msg, want)
		}
	}
	if strings.Contains(msg, string(bgp.FamilyVPNv4)) {
		t.Errorf("Error() = %q, want no other family named", msg)
	}
}

// canonicalPrefix is the form both a received NLRI and a pinned map key
// compare in: masked and in netip's spelling. A string netip cannot parse is
// kept verbatim, so a key a previous run wrote with an odd spelling is still
// recognised.
func TestCanonicalPrefix(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"10.0.0.7/24", "10.0.0.0/24"},
		{"2001:DB8::1/64", "2001:db8::/64"},
		{"10.0.0.0/24", "10.0.0.0/24"},
		{"not-a-prefix", "not-a-prefix"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := canonicalPrefix(tc.in); got != tc.want {
			t.Errorf("canonicalPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A family the VPN path does not handle must be refused before any map write,
// rather than written into a v4 or v6 map by accident.
func TestHeadendFamilyGuard(t *testing.T) {
	fh := newFakeHeadend()
	a := &Applier{headend: fh, localASN: 65000}
	fam := bgp.FamilyEVPN

	if err := a.createHeadend(1, fam, "10.0.0.0/24", &bpf.HeadendEntry{}, bpf.OwnerRPC); err == nil {
		t.Error("createHeadend accepted an unexpected family")
	}
	if err := a.deleteHeadend(1, fam, "10.0.0.0/24", bpf.OwnerRPC); err == nil {
		t.Error("deleteHeadend accepted an unexpected family")
	}
	if len(fh.v4created) != 0 || len(fh.v6created) != 0 {
		t.Errorf("an unexpected family wrote v4 %v v6 %v", fh.v4created, fh.v6created)
	}
	if len(fh.v4deleted) != 0 || len(fh.v6deleted) != 0 {
		t.Errorf("an unexpected family deleted v4 %v v6 %v", fh.v4deleted, fh.v6deleted)
	}
}
