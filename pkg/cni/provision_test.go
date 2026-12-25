package cni

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/sys/unix"
)

const testBinding = `,"rd":"65000:100","rts":[{"family":"vpnv4","rt":"65000:100"}],"locator":"LOC1"`

// A VRF that ADD created for a binding vinberod refuses goes again, so the
// corrected configuration, perhaps with another tableId, starts clean. One
// that was there before, in vinberod or only in the kernel (vinberod adopts
// it), one another pod already uses, and one whose binding may have been made
// by a vinberod that did not answer, stay.
func TestRefusedBindingDeletesTheCreatedVRF(t *testing.T) {
	refused := errors.New("unknown locator")
	for _, tc := range []struct {
		name       string
		set        func(r *recorder, d *fakeDaemon)
		wantDelete bool
	}{
		{"created here", func(_ *recorder, d *fakeDaemon) { d.bindErr = refused }, true},
		{"known before", func(_ *recorder, d *fakeDaemon) { d.bindErr, d.known = refused, true }, false},
		{"a kernel VRF before", func(r *recorder, d *fakeDaemon) {
			d.bindErr, r.links = refused, map[string]bool{"tenant-a": true}
		}, false},
		{"used by another pod", func(r *recorder, d *fakeDaemon) { d.bindErr, r.vrfPorts = refused, true }, false},
		{"made again by somebody else", func(r *recorder, d *fakeDaemon) {
			d.bindErr, r.vrfErr, r.vrfErrAfter = refused, errors.New("made again outside Vinbero"), 1
		}, false},
		{"bound otherwise", func(_ *recorder, d *fakeDaemon) {
			d.bindErr = otherBindingError{errors.New("vrf tenant-a is already bound with rd \"65000:1\"")}
		}, false},
		{"no answer", func(_ *recorder, d *fakeDaemon) {
			d.bindErr = connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
		}, false},
		{"not created", func(r *recorder, _ *fakeDaemon) { r.fail = "rpc vrf-create" }, false},
		{"later failure", func(r *recorder, _ *fakeDaemon) { r.fail = "rpc ac-add" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, _ := newTestPlugin(t, "10.100.1.5/24")
			tc.set(r, p.Daemon("").(*fakeDaemon))
			_ = captureStderr(t, func() {
				if _, err := p.Add(testArgs("c1", "tenant-a", 100, testBinding)); err == nil {
					t.Error("ADD succeeded")
				}
			})
			if got := slices.Contains(r.calls, "rpc vrf-delete tenant-a"); got != tc.wantDelete {
				t.Errorf("VRF deleted = %v, want %v: %v", got, tc.wantDelete, r.calls)
			}
		})
	}
}

// A VRF whose device is not what vinberod has is not bound: the binding
// would advertise the routes of the device's table.
func TestChangedVRFDeviceIsNotBound(t *testing.T) {
	for _, ready := range []bool{true, false} {
		p, r, _ := newTestPlugin(t, "10.100.1.5/24")
		p.Daemon("").(*fakeDaemon).ready = ready
		r.vrfErr = errors.New("made again outside Vinbero")
		if _, err := p.Add(testArgs("c1", "tenant-a", 100, testBinding)); !errors.Is(err, r.vrfErr) {
			t.Errorf("ready %v: ADD = %v, want %v", ready, err, r.vrfErr)
		}
		if callIndex(r.calls, "rpc vrf-bgp-bind") >= 0 || callIndex(r.calls, "enslave") >= 0 {
			t.Errorf("ready %v: calls %v, want neither a bind nor an enslave", ready, r.calls)
		}
	}
}

// A VRF an ADD created for a binding vinberod did not answer for (it timed
// out, or the plugin was killed before it asked) is still the plugin's: the
// ADD that later finds it and gets the binding refused deletes it, once it
// has no ports. One that was bound meanwhile, or made again with another
// device, stays.
func TestRefusedBindingDeletesAVRFAnEarlierADDCreated(t *testing.T) {
	refused := errors.New("unknown locator")
	timedOut := connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
	for _, tc := range []struct {
		name string
		// between runs after the ADD whose binding timed out, before the
		// ADDs whose binding vinberod refuses.
		between     func(t *testing.T, p *Plugin, r *recorder, d *fakeDaemon, s *Store)
		wantDeletes int
	}{
		{"refused later", func(*testing.T, *Plugin, *recorder, *fakeDaemon, *Store) {}, 1},
		{"bound meanwhile", func(t *testing.T, p *Plugin, _ *recorder, d *fakeDaemon, _ *Store) {
			d.bindErr = nil
			if _, err := p.Add(testArgs("c2", "tenant-a", 100, testBinding)); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"found bound", func(t *testing.T, p *Plugin, _ *recorder, d *fakeDaemon, _ *Store) {
			d.ready = true
			if _, err := p.Add(testArgs("c2", "tenant-a", 100, testBinding)); err != nil {
				t.Fatal(err)
			}
			d.ready = false
		}, 0},
		{"bound otherwise, found without the lock", func(t *testing.T, p *Plugin, _ *recorder, d *fakeDaemon, _ *Store) {
			d.ready, d.otherBinding = true, otherBindingError{errors.New("vrf tenant-a is already bound with rd \"65000:1\"")}
			if _, err := p.Add(testArgs("c2", "tenant-a", 100, testBinding)); !hasBinding(err) {
				t.Fatalf("ADD = %v, want the other binding", err)
			}
			d.ready, d.otherBinding = false, nil
		}, 0},
		{"bound otherwise, found under the lock", func(t *testing.T, p *Plugin, _ *recorder, d *fakeDaemon, _ *Store) {
			d.bindErr = otherBindingError{errors.New("vrf tenant-a is already bound with rd \"65000:1\"")}
			_ = captureStderr(t, func() { _, _ = p.Add(testArgs("c2", "tenant-a", 100, testBinding)) })
		}, 0},
		{"made again", func(t *testing.T, _ *Plugin, _ *recorder, _ *fakeDaemon, s *Store) {
			if err := s.markUnbound(unboundVRF{VRF: "tenant-a", TableID: 100, Ifindex: 9, Boot: bootID()}); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"another table", func(t *testing.T, _ *Plugin, _ *recorder, _ *fakeDaemon, s *Store) {
			if err := s.markUnbound(unboundVRF{VRF: "tenant-a", TableID: 200, Ifindex: 7, Boot: bootID()}); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"another boot", func(t *testing.T, _ *Plugin, _ *recorder, _ *fakeDaemon, s *Store) {
			if err := s.markUnbound(unboundVRF{VRF: "tenant-a", TableID: 100, Ifindex: 7, Boot: "before the restart"}); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"a mark that does not decode", func(t *testing.T, _ *Plugin, _ *recorder, _ *fakeDaemon, s *Store) {
			if err := os.WriteFile(s.unboundPath("tenant-a"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"found bound while the node lock is held", func(t *testing.T, p *Plugin, _ *recorder, d *fakeDaemon, s *Store) {
			f, err := s.flockFile(context.Background(), nodeLockFile, unix.LOCK_EX)
			if err != nil {
				t.Fatal(err)
			}
			d.ready = true
			start := time.Now()
			if _, err := p.Add(testArgs("c2", "tenant-a", 100, testBinding)); err != nil {
				t.Fatal(err)
			}
			if waited := time.Since(start); waited > lockWait/2 {
				t.Errorf("ADD waited %v for the node lock", waited)
			}
			_ = f.Close()
			// The mark stays for a later ADD that finds the VRF bound.
			if !s.unbound("tenant-a", 100, 7) {
				t.Fatal("mark dropped without the node lock")
			}
			if _, err := p.Add(testArgs("c5", "tenant-a", 100, testBinding)); err != nil {
				t.Fatal(err)
			}
			d.ready = false
		}, 0},
		{"used by another pod first", func(t *testing.T, p *Plugin, r *recorder, d *fakeDaemon, _ *Store) {
			r.vrfPorts, d.bindErr = true, refused
			_ = captureStderr(t, func() {
				if _, err := p.Add(testArgs("c2", "tenant-a", 100, testBinding)); err == nil {
					t.Error("ADD succeeded")
				}
			})
			if slices.Contains(r.calls, "rpc vrf-delete tenant-a") {
				t.Errorf("a VRF with ports deleted: %v", r.calls)
			}
			r.vrfPorts = false
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			d := p.Daemon("").(*fakeDaemon)
			d.bindErr = timedOut
			if _, err := p.Add(testArgs("c1", "tenant-a", 100, testBinding)); err == nil {
				t.Fatal("ADD succeeded without the binding")
			}
			if slices.Contains(r.calls, "rpc vrf-delete tenant-a") {
				t.Fatalf("VRF deleted although vinberod did not answer: %v", r.calls)
			}
			// The VRF is there now, in the kernel and in vinberod.
			r.links["tenant-a"], d.known = true, true
			tc.between(t, p, r, d, &Store{Dir: dir})
			d.bindErr = refused
			for _, id := range []string{"c3", "c4"} {
				_ = captureStderr(t, func() {
					if _, err := p.Add(testArgs(id, "tenant-a", 100, testBinding)); err == nil {
						t.Error("ADD succeeded")
					}
				})
			}
			if got := countCalls(r.calls, "rpc vrf-delete tenant-a"); got != tc.wantDeletes {
				t.Errorf("VRF deleted %d times, want %d: %v", got, tc.wantDeletes, r.calls)
			}
			// Every case ends without a mark: deleted, bound, or not the
			// VRF the plugin made.
			if _, err := os.Stat((&Store{Dir: dir}).unboundPath("tenant-a")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("mark stays: %v", err)
			}
		})
	}
}

func countCalls(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}
