package server

import (
	"context"
	"slices"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// acAddingExporter refuses every binding, after giving its VRF an AC the
// way a VrfAcAdd running at that moment would.
type acAddingExporter struct {
	fakeVrfExporter
	mgr *vrfbgp.Manager
}

func (e *acAddingExporter) AddVRF(b vrfbgp.Binding) error {
	if _, err := e.mgr.VRF().AddAC(b.VRFName, vrf.AC{Interface: "eth9"}); err != nil {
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

// R24: a refused bind deletes the VRF object its commit created while that
// object is still bare; the VRF list and the state file's VRFs are as
// before, and the object's id is not handed out again. An object that
// existed before the bind, or that got an AC during it, stays.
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
	setup := func(exp VrfExporter) (*VrfBgpServer, *vrfbgp.Manager, *vrfStateRecorder) {
		mgr := vrfbgp.NewManager()
		saved := &vrfStateRecorder{}
		mgr.VRF().SetStore(saved)
		if _, err := mgr.VRF().Ensure("keep"); err != nil {
			t.Fatal(err)
		}
		if err := mgr.VRF().Save(); err != nil {
			t.Fatal(err)
		}
		return NewVrfBgpServer(mgr, exp, nil, nil, nil, nil), mgr, saved
	}

	t.Run("a new object is dropped", func(t *testing.T) {
		s, mgr, saved := setup(&fakeVrfExporter{failOnRD: refusedRD})
		before := saved.last
		bind(s, "fresh")
		if got, want := listedNames(mgr), []string{"keep"}; !slices.Equal(got, want) {
			t.Errorf("VRF list %v, want %v", got, want)
		}
		if got, want := savedNames(saved.last), savedNames(before); !slices.Equal(got, want) {
			t.Errorf("state file VRFs %v, want %v", got, want)
		}
		if saved.last.NextID <= before.NextID {
			t.Errorf("next id %d, want past %d: the dropped object's id stays retired", saved.last.NextID, before.NextID)
		}
	})

	t.Run("an object that existed stays", func(t *testing.T) {
		s, mgr, _ := setup(&fakeVrfExporter{failOnRD: refusedRD})
		bind(s, "keep")
		if got := listedNames(mgr); !slices.Equal(got, []string{"keep"}) {
			t.Errorf("VRF list %v, want keep", got)
		}
	})

	t.Run("an object given an AC during the bind stays", func(t *testing.T) {
		exp := &acAddingExporter{fakeVrfExporter: fakeVrfExporter{failOnRD: refusedRD}}
		s, mgr, _ := setup(exp)
		exp.mgr = mgr
		bind(s, "fresh")
		if got := listedNames(mgr); !slices.Equal(got, []string{"fresh", "keep"}) {
			t.Errorf("VRF list %v, want fresh and keep", got)
		}
	})
}
