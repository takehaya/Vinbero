package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Get reports plugin_aux_index only for an index the SID's plugin slot
// owns, so its result can be created again; the index the daemon allocated
// for plugin_aux_raw is reported as aux_index, with the bytes in
// plugin_aux_raw. It used to come back as plugin_aux_index, which a create
// then refused for its owner.
func TestSidFunctionGetReportsPluginAuxIndexOnlyForThePluginsOwn(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	plugin := pluginAction()

	const hostIdx = "fc00:8::1/128"
	createSid(t, s, &v1.SidFunction{Action: plugin, TriggerPrefix: hostIdx, PluginAuxRaw: []byte{1, 2}})
	got, err := getSid(s, hostIdx)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuxIndex == 0 || got.PluginAuxIndex != 0 {
		t.Fatalf("daemon-allocated aux: aux_index=%d plugin_aux_index=%d, want aux_index only", got.AuxIndex, got.PluginAuxIndex)
	}
	if !bytes.Equal(got.PluginAuxRaw, []byte{1, 2}) {
		t.Fatalf("daemon-allocated aux: plugin_aux_raw = %x, want 0102", got.PluginAuxRaw)
	}
	// The Get result goes back in as a create, and keeps the payload.
	createSid(t, s, got)
	if got.AuxIndex != 0 {
		t.Errorf("the create echoes aux_index %d, an index it released", got.AuxIndex)
	}
	if again, err := getSid(s, hostIdx); err != nil || !bytes.Equal(again.PluginAuxRaw, []byte{1, 2}) {
		t.Fatalf("after creating the Get result again: %v, %v", again, err)
	}

	const ownIdx = "fc00:8::2/128"
	idx, err := mapOps.AllocPluginAux(bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, uint32(plugin)))
	if err != nil {
		t.Fatal(err)
	}
	createSid(t, s, &v1.SidFunction{Action: plugin, TriggerPrefix: ownIdx, PluginAuxIndex: idx})
	got, err = getSid(s, ownIdx)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuxIndex != idx || got.PluginAuxIndex != idx || len(got.PluginAuxRaw) != 0 {
		t.Fatalf("plugin-owned aux: aux_index=%d plugin_aux_index=%d, want both %d", got.AuxIndex, got.PluginAuxIndex, idx)
	}
	createSid(t, s, got)
}

// Get and List read a SID and its aux together: while another SID keeps
// taking the aux index this one just freed, the SID is reported with its own
// payload or not at all.
func TestSidFunctionGetAndListNeverReportAnotherSidsAux(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	const watched, other = "fc00:9::1/128", "fc00:9::2/128"
	install := func(prefix string, b byte) error {
		return mapOps.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: uint8(pluginAction())},
			bpf.NewSidAuxPluginRaw([]byte{b}), bpf.OwnerRPC)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			for _, sid := range []struct {
				prefix string
				b      byte
			}{{watched, 0xaa}, {other, 0xbb}} {
				if err := install(sid.prefix, sid.b); err != nil {
					done <- err
					return
				}
				if err := mapOps.DeleteSidFunction(sid.prefix, bpf.OwnerRPC); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	seen := 0
	check := func(sf *v1.SidFunction) {
		if sf.TriggerPrefix != watched {
			return
		}
		seen++
		if !bytes.Equal(sf.PluginAuxRaw, []byte{0xaa}) {
			t.Errorf("%s reported with payload %x, want aa", watched, sf.PluginAuxRaw)
		}
	}
	for end := time.Now().Add(time.Second); time.Now().Before(end) && !t.Failed(); {
		if sf, err := getSid(s, watched); err == nil {
			check(sf)
		}
		list, err := s.SidFunctionList(context.Background(), connect.NewRequest(&v1.SidFunctionListRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, sf := range list.Msg.SidFunctions {
			check(sf)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Fatal("the SID was never seen installed")
	}
}
