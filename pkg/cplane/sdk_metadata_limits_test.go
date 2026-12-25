package cplane

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	sdkcplane "github.com/takehaya/vinbero/sdk/go/cplane"
)

// The SDK refuses at registration the advertisement metadata the host
// refuses on every declaration, with limits copied from pkg/bgp (a WASM
// guest cannot import it). The copies must stay equal.
func TestSDKMetadataLimitsMatchTheHost(t *testing.T) {
	for _, c := range []struct {
		name      string
		sdk, host int
	}{
		{"min Sub-Sub-TLV type", sdkcplane.MinPrefixSIDSubSubTLVType, bgp.MinCustomPrefixSIDSubSubTLVType},
		{"max Sub-Sub-TLV type", sdkcplane.MaxPrefixSIDSubSubTLVType, bgp.MaxCustomPrefixSIDSubSubTLVType},
		{"Sub-Sub-TLVs", sdkcplane.MaxPrefixSIDSubSubTLVs, bgp.MaxPrefixSIDSubSubTLVs},
		{"Sub-Sub-TLV value bytes", sdkcplane.MaxPrefixSIDSubSubTLVValueBytes, bgp.MaxPrefixSIDSubSubTLVValueBytes},
		{"large communities", sdkcplane.MaxLargeCommunities, bgp.MaxLargeCommunities},
	} {
		if c.sdk != c.host {
			t.Errorf("%s: SDK limit %d, host limit %d", c.name, c.sdk, c.host)
		}
	}
}
