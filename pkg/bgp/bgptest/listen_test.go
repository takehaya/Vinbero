package bgptest_test

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/bgptest"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

func TestSessionCanStartAfterABusyPort(t *testing.T) {
	busy := bgptest.BusyPort(t)
	s := gobgp.NewSession(zap.NewNop())
	defer func() { _ = s.Stop(context.Background()) }()
	port := bgptest.Listen(t, busy, func(port int32) error {
		return s.Start(t.Context(), bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: port})
	})
	if port == busy {
		t.Fatalf("speaker used occupied port %d", busy)
	}
}
