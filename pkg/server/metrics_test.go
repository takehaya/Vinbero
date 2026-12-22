package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestServer_MetricsEndpointMountedPerInstance(t *testing.T) {
	// Two servers created in the same process must each have their own
	// Prometheus registry without colliding on global registration.
	for range 2 {
		cfg := &config.Config{}
		cfg.Setting.EnableStats = true
		srv := NewServer(
			cfg, nil, nil, nil,
			locator.NewManager(), vrfbgp.NewManager(),
			nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
			zap.NewNop(),
		)
		srv.Setup()

		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"vinbero_xdp_stats_enabled 1",
			"vinbero_bgp_enabled 0",
			"vinbero_prober_enabled 0",
			"go_goroutines",
			"process_open_fds",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET /metrics body missing %q", want)
			}
		}
	}
}
