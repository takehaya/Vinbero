package wasm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A table is allocated on the daemon's Go heap at its declared size when
// the module is instantiated, outside the memory limit. One larger than
// MaxTableEntries is refused before anything is compiled, with an error
// that names the limit.
func TestTableLargerThanTheLimitIsRefused(t *testing.T) {
	inst, err := instantiate(t, "bigtable", Config{})
	if err == nil {
		_ = inst.Close(context.Background())
		t.Fatal("a module declaring a table over the limit was admitted")
	}
	if !errors.Is(err, ErrAdmission) {
		t.Fatalf("error = %v, want ErrAdmission", err)
	}
	if want := fmt.Sprint(MaxTableEntries); !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not name the limit %s", err, want)
	}
}

// table.grow on a table with no maximum would otherwise allocate up to 2^32
// entries on the Go heap. The host gives the table a maximum, so a grow
// past MaxTableEntries fails as the specification has a failed grow fail,
// by returning -1, and a grow within it still works.
func TestTableGrowStopsAtTheLimit(t *testing.T) {
	inst := mustInstantiate(t, "tablegrow", Config{})
	grow := inst.mod.ExportedFunction("grow")
	if grow == nil {
		t.Fatal("fixture exports no grow")
	}
	ctx := context.Background()
	// The table starts with one entry, so this asks for one past the limit.
	res, err := grow.Call(ctx, uint64(MaxTableEntries))
	if err != nil {
		t.Fatalf("grow past the limit: %v", err)
	}
	if got := int32(res[0]); got != -1 {
		t.Fatalf("grow past the limit returned %d, want -1", got)
	}
	res, err = grow.Call(ctx, uint64(MaxTableEntries-1))
	if err != nil {
		t.Fatalf("grow to the limit: %v", err)
	}
	if got := int32(res[0]); got != 1 {
		t.Fatalf("grow to the limit returned %d, want the old size 1", got)
	}
	res, err = grow.Call(ctx, 1)
	if err != nil {
		t.Fatalf("grow at the limit: %v", err)
	}
	if got := int32(res[0]); got != -1 {
		t.Fatalf("grow at the limit returned %d, want -1", got)
	}
}

// Every table gets a maximum. A table may grow into what the others leave
// of the limit, in table order, and never past the maximum it declared.
func TestBoundTablesSharesTheLimit(t *testing.T) {
	section := appendU32(nil, 4)
	section = append(section, refTypeExternref, limitsMinMax)
	section = appendU32(section, 20)
	section = appendU32(section, 30)
	section = append(section, refTypeFuncref, limitsMinOnly)
	section = appendU32(section, 10)
	section = append(section, refTypeFuncref, limitsMinMax)
	section = appendU32(section, 5)
	section = appendU32(section, MaxTableEntries)
	section = append(section, refTypeFuncref, limitsMinOnly)
	section = appendU32(section, 0)

	out, err := boundTables(section)
	if err != nil {
		t.Fatalf("boundTables: %v", err)
	}
	tables, err := readTables(&wasmReader{b: out})
	if err != nil {
		t.Fatalf("read rewritten section: %v", err)
	}
	// The minima take 35 entries. The first table keeps its own maximum,
	// the second gets the rest of the limit, and the others none.
	want := []tableType{
		{ref: refTypeExternref, min: 20, max: 30, hasMax: true},
		{ref: refTypeFuncref, min: 10, max: MaxTableEntries - 25 - 10, hasMax: true},
		{ref: refTypeFuncref, min: 5, max: 5, hasMax: true},
		{ref: refTypeFuncref, min: 0, max: 0, hasMax: true},
	}
	if len(tables) != len(want) {
		t.Fatalf("got %d tables, want %d", len(tables), len(want))
	}
	var total uint32
	for i := range want {
		if tables[i] != want[i] {
			t.Errorf("table %d = %+v, want %+v", i, tables[i], want[i])
		}
		total += tables[i].max
	}
	if total != MaxTableEntries {
		t.Errorf("the maxima add up to %d, want %d", total, MaxTableEntries)
	}
}

// A table whose maximum is below its minimum is refused before the limit is
// shared out, which would otherwise subtract past zero.
func TestTableMaximumBelowItsMinimumIsRefused(t *testing.T) {
	section := appendU32(nil, 1)
	section = append(section, refTypeFuncref, limitsMinMax)
	section = appendU32(section, 2)
	section = appendU32(section, 1)
	if _, err := boundTables(section); err == nil {
		t.Fatal("a table with its maximum below its minimum was accepted")
	}
}

// The limit counts all tables together, so several tables each under it
// are refused when their sum is over it.
func TestTablesOverTheLimitTogetherAreRefused(t *testing.T) {
	section := appendU32(nil, 2)
	for range 2 {
		section = append(section, refTypeFuncref, limitsMinOnly)
		section = appendU32(section, MaxTableEntries/2+1)
	}
	if _, err := boundTables(section); err == nil {
		t.Fatal("tables over the limit together were accepted")
	}
}
