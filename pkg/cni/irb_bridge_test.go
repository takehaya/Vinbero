package cni

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/netresource"
)

// vinberod refuses an IRB on a bridge that has this plugin's drop filter,
// which it finds by name.
func TestInputDropNameIsTheOneVinberodRefuses(t *testing.T) {
	if inputDropName != netresource.CNIBridgeDropFilter {
		t.Fatalf("inputDropName = %q, netresource.CNIBridgeDropFilter = %q", inputDropName, netresource.CNIBridgeDropFilter)
	}
}
