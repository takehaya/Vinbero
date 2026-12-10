package server

import (
	"context"
	"errors"
	"slices"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// duringExporter refuses every binding after running during, as another
// writer acting between the bind's ensure and its refusal would.
type duringExporter struct {
	fakeVrfExporter
	during func(b vrfbgp.Binding) error
}

func (e *duringExporter) AddVRF(b vrfbgp.Binding) error {
	if err := e.during(b); err != nil {
		return err
	}
	return e.fakeVrfExporter.AddVRF(b)
}

func savedNames(st vrf.State) []string {
	var names []string
	for _, v := range st.VRFs {
		names = append(names, v.Name)
	}
	slices.Sort(names)
	return names
}

func listedNames(mgr *vrfbgp.Manager) []string {
	var names []string
	for _, v := range mgr.VRF().List() {
		names = append(names, v.Name)
	}
	slices.Sort(names)
	return names
}

// R24: a refused bind deletes the VRF object its commit created, through
// the id lease and the headend check, while that object is still bare; the
// VRF list and the state file's VRFs are as before, and the object's id is
// not handed out again. Anything else keeps the object.
func TestVrfBgp_RefusedFirstBindDropsItsVRF(t *testing.T) {
	const refusedRD = "65000:9"
	bind := func(s *VrfBgpServer, name string) {
		t.Helper()
		resp, err := s.VrfBgpBind(context.Background(), bindReq(&v1.VrfBgpBinding{
			VrfName: name, Rd: refusedRD, DefaultLocator: "LOC1", Redistribute: []string{"static"},
		}))
		if err != nil || len(resp.Msg.GetErrors()) != 1 {
			t.Fatalf("bind %s: %v %+v, want refused", name, err, resp)
		}
	}
	type env struct {
		s     *VrfBgpServer
		mgr   *vrfbgp.Manager
		saved *vrfStateRecorder
	}
	setup := func(t *testing.T, during func(env, vrfbgp.Binding) error, check func(string, uint32) error) env {
		t.Helper()
		mgr := vrfbgp.NewManager()
		saved := &vrfStateRecorder{}
		mgr.VRF().SetStore(saved)
		if _, err := mgr.VRF().Ensure("keep"); err != nil {
			t.Fatal(err)
		}
		if err := mgr.VRF().Save(); err != nil {
			t.Fatal(err)
		}
		e := env{mgr: mgr, saved: saved}
		exp := &duringExporter{fakeVrfExporter: fakeVrfExporter{failOnRD: refusedRD}}
		exp.during = func(b vrfbgp.Binding) error {
			if during == nil {
				return nil
			}
			return during(e, b)
		}
		e.s = NewVrfBgpServer(mgr, exp, nil, nil, nil, nil)
		if check != nil {
			e.s.SetVrfRefCheck(check)
		}
		return e
	}
	noRefs := func(string, uint32) error { return nil }
	wantListed := func(t *testing.T, e env, want ...string) {
		t.Helper()
		if got := listedNames(e.mgr); !slices.Equal(got, want) {
			t.Errorf("VRF list %v, want %v", got, want)
		}
	}

	t.Run("a new bare object is dropped", func(t *testing.T) {
		e := setup(t, nil, noRefs)
		before := e.saved.last
		bind(e.s, "fresh")
		wantListed(t, e, "keep")
		if got, want := savedNames(e.saved.last), savedNames(before); !slices.Equal(got, want) {
			t.Errorf("state file VRFs %v, want %v", got, want)
		}
		if e.saved.last.NextID <= before.NextID {
			t.Errorf("next id %d, want past %d: the dropped object's id stays retired", e.saved.last.NextID, before.NextID)
		}
	})

	t.Run("an object that existed stays", func(t *testing.T) {
		e := setup(t, nil, noRefs)
		bind(e.s, "keep")
		wantListed(t, e, "keep")
	})

	for name, give := range map[string]func(*vrf.Manager, string) error{
		"an AC": func(m *vrf.Manager, n string) error { _, err := m.AddAC(n, vrf.AC{Interface: "eth9"}); return err },
		"a device": func(m *vrf.Manager, n string) error {
			_, err := m.SetDevice(n, vrf.Device{TableID: 100})
			return err
		},
		"a bridge": func(m *vrf.Manager, n string) error {
			_, err := m.SetBridge(n, vrf.Bridge{Name: "br9", BdID: 9})
			return err
		},
	} {
		t.Run("an object given "+name+" during the bind stays", func(t *testing.T) {
			e := setup(t, func(e env, b vrfbgp.Binding) error { return give(e.mgr.VRF(), b.VRFName) }, noRefs)
			bind(e.s, "fresh")
			wantListed(t, e, "fresh", "keep")
		})
	}

	t.Run("an object headend state names stays", func(t *testing.T) {
		e := setup(t, nil, func(string, uint32) error { return errors.New("1 headend entry") })
		bind(e.s, "fresh")
		wantListed(t, e, "fresh", "keep")
	})

	t.Run("with no check the object stays", func(t *testing.T) {
		e := setup(t, nil, nil)
		bind(e.s, "fresh")
		wantListed(t, e, "fresh", "keep")
	})

	t.Run("a failed save keeps it on disk until the next save", func(t *testing.T) {
		e := setup(t, func(e env, _ vrfbgp.Binding) error {
			e.saved.err = errors.New("disk full") // the save after the drop fails
			return nil
		}, noRefs)
		bind(e.s, "fresh")
		wantListed(t, e, "keep")
		if got := savedNames(e.saved.last); !slices.Equal(got, []string{"fresh", "keep"}) {
			t.Errorf("state file VRFs %v, want the dropped object still there", got)
		}
		e.saved.err = nil
		if err := e.mgr.VRF().Save(); err != nil {
			t.Fatal(err)
		}
		if got := savedNames(e.saved.last); !slices.Equal(got, []string{"keep"}) {
			t.Errorf("after the next save: %v, want keep", got)
		}
	})
}
