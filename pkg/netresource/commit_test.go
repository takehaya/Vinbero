package netresource

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
)

// writeHook replaces writeStateFile for one test. fn sees each snapshot and
// returns the write's error (nil writes it as the real function does).
func writeHook(t *testing.T, fn func(data []byte) error) {
	t.Helper()
	old := writeStateFile
	writeStateFile = func(path string, data []byte) error {
		if err := fn(data); err != nil {
			return err
		}
		return old(path, data)
	}
	t.Cleanup(func() { writeStateFile = old })
}

func newCommitManager(t *testing.T) *ResourceManager {
	t.Helper()
	m, err := NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func runAll(n int, fn func(i int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { fn(i) })
	}
	wg.Wait()
}

func savedDevices(t *testing.T, m *ResourceManager) []string {
	t.Helper()
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range m2.ListDevices() {
		names = append(names, d.Name)
	}
	slices.Sort(names)
	return names
}

// Changes made at once share writes: 20 saves while each write takes 30 ms
// need far fewer than 20 writes, and each returns once its change is in the
// file.
func TestGroupCommitSharesWrites(t *testing.T) {
	m := newCommitManager(t)
	var writes atomic.Int32
	writeHook(t, func([]byte) error {
		writes.Add(1)
		time.Sleep(30 * time.Millisecond)
		return nil
	})
	const n = 20
	runAll(n, func(i int) {
		name := fmt.Sprintf("vb%d", i)
		if err := m.AddDevice(name, "generic"); err != nil {
			t.Error(err)
			return
		}
		// Returned: the change is on disk.
		if !slices.Contains(savedDevices(t, m), name) {
			t.Errorf("AddDevice %s returned before the file held it", name)
		}
	})
	if w := writes.Load(); w >= n/2 {
		t.Errorf("%d saves took %d writes; they should share them", n, w)
	}
	if got := savedDevices(t, m); len(got) != n {
		t.Errorf("file holds %d devices, want %d", len(got), n)
	}
}

// A snapshot holds every change made before the ones it holds: when a
// change b is made after a change a, no written file has b without a.
func TestGroupCommitKeepsTheOrderOfChanges(t *testing.T) {
	m := newCommitManager(t)
	var mu sync.Mutex
	var snapshots [][]byte
	writeHook(t, func(data []byte) error {
		mu.Lock()
		snapshots = append(snapshots, slices.Clone(data))
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		return nil
	})
	runAll(10, func(i int) {
		a, b := fmt.Sprintf("\"a%d\"", i), fmt.Sprintf("\"b%d\"", i)
		waitA := m.AddDeviceLater(strings.Trim(a, `"`), "generic")
		if err := m.AddDevice(strings.Trim(b, `"`), "generic"); err != nil {
			t.Error(err)
		}
		if err := waitA(); err != nil {
			t.Error(err)
		}
	})
	for _, s := range snapshots {
		for i := range 10 {
			a, b := fmt.Sprintf("\"a%d\"", i), fmt.Sprintf("\"b%d\"", i)
			if bytes.Contains(s, []byte(b)) && !bytes.Contains(s, []byte(a)) {
				t.Fatalf("a snapshot holds %s without %s, which was made before it", b, a)
			}
		}
	}
}

// A failed write fails every save it held; memory keeps the changes, and
// the next save, even one that changes nothing, writes them all.
func TestGroupCommitWriteFailure(t *testing.T) {
	m := newCommitManager(t)
	var fail atomic.Bool
	fail.Store(true)
	writeHook(t, func([]byte) error {
		time.Sleep(20 * time.Millisecond)
		if fail.Load() {
			return errors.New("no space left on device")
		}
		return nil
	})
	var failed atomic.Int32
	runAll(8, func(i int) {
		if err := m.AddDevice(fmt.Sprintf("vb%d", i), "generic"); err != nil {
			failed.Add(1)
		}
	})
	if failed.Load() != 8 {
		t.Errorf("%d of 8 saves held by failed writes failed, want 8", failed.Load())
	}
	if len(m.ListDevices()) != 8 {
		t.Errorf("memory lost the changes of the failed writes: %v", m.ListDevices())
	}
	if !m.fileBehind.Load() {
		t.Error("the file is behind memory, but fileBehind is not set")
	}
	fail.Store(false)
	if err := m.Synced()(); err != nil {
		t.Fatalf("a save after the failure: %v", err)
	}
	if got := savedDevices(t, m); len(got) != 8 {
		t.Errorf("file holds %v after the retry, want all 8", got)
	}
}

// A caller that changed nothing still waits for a write in flight: it must
// not report a state that is not on disk yet.
func TestSyncedWaitsForAWriteInFlight(t *testing.T) {
	m := newCommitManager(t)
	release := make(chan struct{})
	var once sync.Once
	writeHook(t, func([]byte) error {
		once.Do(func() { <-release })
		return nil
	})
	added := make(chan error, 1)
	go func() { added <- m.AddDevice("vb0", "generic") }()
	time.Sleep(50 * time.Millisecond) // the write is in flight
	synced := make(chan error, 1)
	go func() { synced <- m.Synced()() }()
	select {
	case err := <-synced:
		t.Fatalf("Synced returned (%v) while the write of an earlier change was in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
}

// A reverting saver's refused record never reaches the disk through a group
// write made while it was in memory: the group writer waits for writeMu.
func TestGroupCommitDoesNotWriteARevertedRecord(t *testing.T) {
	m := newCommitManager(t)
	var withRefused atomic.Int32
	writeHook(t, func(data []byte) error {
		time.Sleep(time.Millisecond)
		if bytes.Contains(data, []byte("refused-vrf")) {
			withRefused.Add(1)
			return errors.New("refused")
		}
		return nil
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 30 {
			_ = m.AddDevice(fmt.Sprintf("vb%d", i), "generic")
		}
	}()
	for range 30 {
		if err := m.SaveRuntimeVrfBindings([]ManagedVrfBinding{{VRFName: "refused-vrf"}}); err == nil {
			t.Fatal("the refused binding was saved")
		}
	}
	<-done
	if n := withRefused.Load(); n != 30 {
		t.Errorf("%d writes held the refused binding, want only the 30 of its own saver", n)
	}
	data, err := os.ReadFile(m.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("refused-vrf")) {
		t.Error("the refused binding is on disk")
	}
}

// A save that changes nothing still writes the changes made before it that
// are not on disk yet (here one whose saver has not waited): it must not
// report a state that is not durable.
func TestUnchangedSaveWritesEarlierChanges(t *testing.T) {
	for name, save := range map[string]func(*ResourceManager) error{
		"reverting": func(m *ResourceManager) error { return m.SaveRuntimeVrfBindings(nil) },
		"keeping":   func(m *ResourceManager) error { return m.DropRuntimeVrfPolicy() },
		"l2 drop":   func(m *ResourceManager) error { return m.DropL2Circuits(nil) },
		"devices":   func(m *ResourceManager) error { return m.RemoveDevicesLater("absent")() },
	} {
		t.Run(name, func(t *testing.T) {
			m := newCommitManager(t)
			_ = m.AddDeviceLater("vb0", "generic") // staged, not waited for
			if err := save(m); err != nil {
				t.Fatal(err)
			}
			if got := savedDevices(t, m); !slices.Contains(got, "vb0") {
				t.Errorf("an unchanged save returned with an earlier change off disk (file holds %v)", got)
			}
		})
	}
}
