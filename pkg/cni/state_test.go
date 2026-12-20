package cni

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// An attachment key names one file under the store directory: a key with a
// separator, a NUL, or "." / ".." would escape it or name the directory.
func TestStoreRejectsInvalidKeys(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	for _, key := range []string{"", "a/b", "a\x00b", ".", ".."} {
		for _, tc := range []struct {
			name string
			call func() error
		}{
			{"Get container", func() error { _, _, err := s.Get(key, "net1"); return err }},
			{"Get interface", func() error { _, _, err := s.Get("c1", key); return err }},
			{"Put container", func() error { return s.Put(Attachment{ContainerID: key, IfName: "net1"}) }},
			{"Delete interface", func() error { return s.Delete("c1", key) }},
		} {
			t.Run(tc.name+"/"+key, func(t *testing.T) {
				if err := tc.call(); err == nil || !strings.Contains(err.Error(), "invalid attachment key") {
					t.Errorf("store call with key %q = %v", key, err)
				}
			})
		}
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("invalid keys left files behind: %v", entries)
	}
}

func TestStoreGet(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if _, ok, err := s.Get("c1", "net1"); err != nil || ok {
		t.Errorf("Get without a record = %v, %v; want no record", ok, err)
	}
	if err := os.WriteFile(s.path("c1", "net1"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get("c1", "net1"); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Errorf("Get of a broken record = %v", err)
	}

	// Put refuses a record whose raw configuration is not JSON.
	if err := s.Put(Attachment{ContainerID: "c2", IfName: "net1", Conf: json.RawMessage("{not json")}); err == nil {
		t.Error("Put accepted a record with a broken raw configuration")
	}

	// A store directory that is a regular file cannot be created.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&Store{Dir: file}).Put(Attachment{ContainerID: "c3", IfName: "net1"}); err == nil {
		t.Error("Put with a file as its directory succeeded")
	}

	// Delete of a record that is not there is done.
	if err := s.Delete("c9", "net1"); err != nil {
		t.Errorf("Delete without a record: %v", err)
	}
}

// A record that cannot be read is an error, not an empty store: DEL must not
// mistake it for an attachment that was never recorded.
func TestStoreGetUnreadableRecord(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 0000 file")
	}
	s := &Store{Dir: t.TempDir()}
	host, _ := vethNames("c1", "net1")
	if err := s.Put(Attachment{ContainerID: "c1", IfName: "net1", HostVeth: host}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Get("c1", "net1"); err != nil || !ok {
		t.Fatalf("Get of the readable record = %v, %v", ok, err)
	}
	if err := os.Chmod(s.path("c1", "net1"), 0); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Get("c1", "net1"); err == nil || ok {
		t.Errorf("Get of an unreadable record = %v, %v", ok, err)
	}
}

// The sweep lists only regular *.json files named after the attachment they
// record: a broken file, a hidden marker or another program's file is not an
// attachment to undo.
func TestStoreListSkipsForeignEntries(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Dir: dir}
	host, _ := vethNames("c1", "net1")
	if err := s.Put(Attachment{ContainerID: "c1", IfName: "net1", VRF: "tenant-a", HostVeth: host}); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"c5_net1.json":   `{"containerId":"c5","ifName":"net1","hostVeth":"` + host + `"}`, // another attachment's veth
		"c2_net1.json":   `{"containerId":"other","ifName":"net1"}`,                        // name and record disagree
		"bad.json":       `{not json`,
		".hidden.json":   `{"containerId":"h","ifName":"net1"}`,
		"notes.txt":      `x`,
		"a_b_net1.json":  `{"containerId":"a/b","ifName":"net1"}`, // key would leave the directory
		"c3_net1.json":   `{}`,                                    // no key at all
		"c4_net1.json.t": `{}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	var got []Attachment
	var err error
	out := captureStderr(t, func() { got, err = s.List() })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ContainerID != "c1" || got[0].IfName != "net1" {
		t.Errorf("List = %+v, want only c1/net1", got)
	}
	// A record file the sweep cannot undo is named, so it does not keep
	// its lease without a trace.
	for _, name := range []string{"c2_net1.json", "bad.json", "a_b_net1.json", "c3_net1.json"} {
		if !strings.Contains(out, filepath.Join(dir, name)) {
			t.Errorf("List did not warn about %s; stderr:\n%s", name, out)
		}
	}
	for _, name := range []string{".hidden.json", "notes.txt", "c4_net1.json.t", "sub.json"} {
		if strings.Contains(out, name) {
			t.Errorf("List warned about %s, which is no record file; stderr:\n%s", name, out)
		}
	}
}

// A marker that does not hold two Unix times is no outage, not the start of
// an epoch-long one.
func TestReadOutageMalformed(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if _, _, ok := s.readOutage(); ok {
		t.Fatal("readOutage without a marker reported an outage")
	}
	if err := os.WriteFile(filepath.Join(s.Dir, unreachableMarker), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.readOutage(); ok {
		t.Error("readOutage of a malformed marker reported an outage")
	}
	start := time.Unix(1700000000, 123)
	if err := os.WriteFile(filepath.Join(s.Dir, unreachableMarker),
		fmt.Appendf(nil, "%d %d\n", start.UnixNano(), start.UnixNano()), 0o600); err != nil {
		t.Fatal(err)
	}
	gotStart, gotLast, ok := s.readOutage()
	if !ok || !gotStart.Equal(start) || !gotLast.Equal(start) {
		t.Errorf("readOutage = %v, %v, %v", gotStart, gotLast, ok)
	}
}

// Put syncs the new file before it takes the record's name, and the
// directory after, so a crash finds the old record or the new one.
func TestPutSyncsFileThenDirectory(t *testing.T) {
	old := syncFile
	t.Cleanup(func() { syncFile = old })
	s := &Store{Dir: t.TempDir()}
	record := s.path("c1", "net1")
	var synced []string
	syncFile = func(f *os.File) error {
		_, err := os.Stat(record)
		synced = append(synced, fmt.Sprintf("%s named=%v", filepath.Base(f.Name()), err == nil))
		return nil
	}
	if err := s.Put(Attachment{ContainerID: "c1", IfName: "net1"}); err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Base(record) + ".tmp named=false", filepath.Base(s.Dir) + " named=true"}
	if !slices.Equal(synced, want) {
		t.Errorf("synced %q, want %q", synced, want)
	}

	syncFile = func(*os.File) error { return errors.New("disk full") }
	if err := s.Put(Attachment{ContainerID: "c2", IfName: "net1"}); err == nil {
		t.Error("Put succeeded although the file could not be synced")
	}
	if _, err := os.Stat(s.path("c2", "net1")); !os.IsNotExist(err) {
		t.Errorf("a record that was not synced took its name: %v", err)
	}
}
