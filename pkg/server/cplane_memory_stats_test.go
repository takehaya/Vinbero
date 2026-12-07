package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane"
)

type memoryStatsManager struct{ fakeCplane }

func (*memoryStatsManager) Stats() []cplane.PluginStats {
	return []cplane.PluginStats{{Name: "grow", Backend: cplane.BackendWASM, MemoryPages: 40, MemoryPeakPages: 250, MemoryMaxPages: 256}}
}

// The memory figures reach the wire unchanged, so a client sees how close a
// plugin came to its limit.
func TestCplaneStatsCarryLinearMemory(t *testing.T) {
	s := &PluginServer{cplane: &memoryStatsManager{}}
	resp, err := s.CplanePluginStats(context.Background(), connect.NewRequest(&v1.CplanePluginStatsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Plugins) != 1 {
		t.Fatalf("plugins = %d, want 1", len(resp.Msg.Plugins))
	}
	p := resp.Msg.Plugins[0]
	if p.GetMemoryPages() != 40 || p.GetMemoryPeakPages() != 250 || p.GetMemoryMaxPages() != 256 {
		t.Fatalf("memory = %d/%d/%d, want 40/250/256", p.GetMemoryPages(), p.GetMemoryPeakPages(), p.GetMemoryMaxPages())
	}
}
