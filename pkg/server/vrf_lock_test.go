package server

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// An RPC that changes ACs waits for the manager's mutation lock, which an
// attach holds while it repairs a port's ingress.
func TestServerVrfServiceWaitsForARepair(t *testing.T) {
	mgr := vrfbgp.NewManager()
	s := NewServer(&config.Config{}, nil, nil, nil, locator.NewManager(), mgr, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
	s.Setup()
	ts := httptest.NewServer(s.Mux())
	t.Cleanup(ts.Close)
	client := vinberov1connect.NewVrfServiceClient(ts.Client(), ts.URL)

	repair := mgr.VRF().MutationLock()
	repair.Lock()
	done := make(chan error, 1)
	go func() {
		// Refused, but only under the lock.
		_, err := client.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
			Name: "tenant", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 5000}}))
		done <- err
	}()
	select {
	case err := <-done:
		t.Errorf("VrfAcAdd answered during the repair: %v", err)
		repair.Unlock()
		return
	case <-time.After(200 * time.Millisecond):
	}
	repair.Unlock()
	if err := <-done; connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("VrfAcAdd = %v", err)
	}
}

// A new AC gets its runtime mark after its first reconcile gave it a port. A
// rename followed during that reconcile, of the interface that had the name
// before, therefore leaves it alone.
func TestVrfServer_AcAddDuringLateRename(t *testing.T) {
	s, prog := newTestVrfServer()
	ac := vrf.AC{Interface: "eth0"}
	prog.onIngress = func() {
		s.mgr.RenameRuntimeACsLater(map[string]vrf.InterfaceRename{ac.Interface: {Name: "eth9", Ifindex: 99}})
	}
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant", Ac: &v1.VrfAc{InterfaceName: ac.Interface}})); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.mgr.Get("tenant"); !slices.Equal(v.ACs, []vrf.AC{ac}) {
		t.Errorf("the new AC took the old interface's name: %v", v.ACs)
	}
}
