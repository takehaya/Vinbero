package daemonmap

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeMap struct {
	id     uint32
	closed *[]uint32
}

func (f fakeMap) Close() error {
	*f.closed = append(*f.closed, f.id)
	return nil
}

func writeFdinfo(t *testing.T, root string, pid string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(root, pid, "fdinfo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseMapID(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint32
	}{
		{"pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nmap_type:\t11\nmap_id:\t42\n", 42},
		{"pos:\t0\nflags:\t02\n", 0},                     // not a map
		{"map_id:\t99999999999\n", 0},                    // out of range
		{"prog_type:\t6\nprog_id:\t7\n", 0},              // a program, not a map
		{"map_type:\t1\nmap_id: \t 7 \nfrozen:\t0\n", 7}, // surrounding blanks
	} {
		if got := parseMapID(tc.in); got != tc.want {
			t.Errorf("parseMapID(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestOpenSelectsNamedMapsOfOneProcess(t *testing.T) {
	root := t.TempDir()
	writeFdinfo(t, root, "100", map[string]string{
		"0": "pos:\t0\n",        // stdin
		"3": "map_id:\t11\n",    // headend_v4_map
		"4": "map_id:\t12\n",    // an unrelated map
		"5": "prog_id:\t9\n",    // a program
		"6": "map_id:\t13\n",    // a second map of the same name
		"7": "map_id:\t14\n",    // freed after listing
		"8": "map_id:\t15\n",    // ecmp_group_map
		"9": "map_id:\tbogus\n", // unparsable
	})
	names := map[uint32]string{11: "headend_v4_map", 12: "other", 13: "headend_v4_map", 15: "ecmp_group_map"}
	var closed []uint32
	openID := func(id uint32) (fakeMap, string, error) {
		name, ok := names[id]
		if !ok {
			return fakeMap{}, "", errors.New("no such map")
		}
		return fakeMap{id: id, closed: &closed}, name, nil
	}
	got, err := open(root, 100, []string{"headend_v4_map", "ecmp_group_map"}, openID)
	if err != nil {
		t.Fatal(err)
	}
	if got["headend_v4_map"].id != 11 || got["ecmp_group_map"].id != 15 || len(got) != 2 {
		t.Fatalf("selected %+v", got)
	}
	slices.Sort(closed)
	if !slices.Equal(closed, []uint32{12, 13}) {
		t.Fatalf("unselected maps must be closed, got %v", closed)
	}

	closed = nil
	_, err = open(root, 100, []string{"headend_v4_map", "headend_v6_map"}, openID)
	if err == nil || !strings.Contains(err.Error(), `map "headend_v6_map" not found among pid 100's file descriptors`) {
		t.Fatalf("missing map: %v", err)
	}
	slices.Sort(closed)
	if !slices.Equal(closed, []uint32{11, 12, 13, 15}) {
		t.Fatalf("a failed open must release what it found, closed %v", closed)
	}

	_, err = open(root, 200, []string{"headend_v4_map"}, openID)
	if err == nil || !strings.Contains(err.Error(), "is 200 the vinberod pid, and are we root?") {
		t.Fatalf("missing process: %v", err)
	}
}
