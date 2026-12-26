package bgpobserver

import (
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func TestRequiresFullBGPInput(t *testing.T) {
	if _, err := New(0, nil); err == nil {
		t.Fatal("missing BGPPath feature accepted")
	}
	c, err := New(cplane.FeatureBGPPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Tick(123)
	if got := c.Update([]cplane.Event{{Kind: cplane.EventEndOfReplay}}); len(got) != 0 {
		t.Fatal("non-route event quarantined")
	}
}

// A withdrawal that names its path by key alone, as the host sends to a
// plugin with an input policy, is logged and not quarantined.
func TestKeyOnlyWithdrawalIsNotQuarantined(t *testing.T) {
	var lines []string
	c, err := New(cplane.FeatureBGPPath, func(_ cplane.LogLevel, msg string) { lines = append(lines, msg) })
	if err != nil {
		t.Fatal(err)
	}
	wd := cplane.Route{Family: "vpnv4", Withdraw: true, Peer: "192.0.2.1", PathID: 7, BGPPath: &cplane.BGPPath{
		Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, RouteKey: []byte{0x58, 0x0a},
	}}
	if got := c.Update([]cplane.Event{{Kind: cplane.EventRoute, Sequence: 3, Route: wd}}); len(got) != 0 {
		t.Fatalf("key-only withdrawal answered %+v", got)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "withdraw=true") || !strings.Contains(lines[0], "path_id=7") || !strings.Contains(lines[0], "route_key=580a") {
		t.Fatalf("log = %q", lines)
	}
	// Without a key it is still malformed.
	wd.BGPPath.RouteKey = nil
	if got := c.Update([]cplane.Event{{Kind: cplane.EventRoute, Sequence: 4, Route: wd}}); len(got) != 1 || got[0].Disposition != cplane.Quarantine {
		t.Fatalf("withdrawal without a key answered %+v", got)
	}
}
