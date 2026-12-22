package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// When several of the daemon's constants do not fit the plugin's variables,
// the error names the first of them by name, every time.
func TestSetConstantsNamesTheFirstMismatchInNameOrder(t *testing.T) {
	spec, err := bpf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name, v := range spec.Variables {
		if v.Size() != 8 {
			names = append(names, name)
		}
	}
	if len(names) < 2 {
		t.Fatalf("want two variables of other than 8 bytes, the ELF has %v", names)
	}
	slices.Sort(names)
	constants := map[string]any{}
	for _, name := range names {
		constants[name] = uint64(1) // of another size than each of them
	}
	for range 50 {
		err := setConstants(spec, constants)
		if err == nil || !strings.Contains(err.Error(), "constant "+names[0]+":") {
			t.Fatalf("want the error to name %s, got %v", names[0], err)
		}
	}
}
