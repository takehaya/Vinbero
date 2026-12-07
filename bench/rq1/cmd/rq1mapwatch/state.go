//go:build bench

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
)

// Stamp bounds one sweep. Wall times are CLOCK_REALTIME Unix nanoseconds,
// comparable with the other instruments' records; Mono times are
// CLOCK_MONOTONIC. A change first observed in a sweep happened after the
// previous sweep started reading and before this sweep ended.
type Stamp struct {
	Sweep         uint64 `json:"sweep"`
	StartUnixNS   int64  `json:"start_unix_ns"`
	EndUnixNS     int64  `json:"end_unix_ns"`
	StartMonoNS   int64  `json:"start_mono_ns"`
	EndMonoNS     int64  `json:"end_mono_ns"`
	PrevStartUnix int64  `json:"prev_start_unix_ns,omitempty"`
}

type observed struct {
	entry      Entry
	forwarding [][]string
	// since is the sweep that first saw this forwarding. Changes to other
	// fields are logged but do not move it, because matching compares
	// forwarding only.
	since Stamp
}

// Change is one difference between consecutive sweeps.
type Change struct {
	Op    string `json:"op"` // "set" or "del"
	Key   Key    `json:"key"`
	Entry *Entry `json:"entry,omitempty"`
}

// tracker keeps the latest sweep, when each key's current forwarding was
// first observed, and the latest sweep that removed any key.
type tracker struct {
	current     map[Key]*observed
	lastRemoval *Stamp
	first       *Stamp
}

func newTracker() *tracker {
	return &tracker{current: make(map[Key]*observed)}
}

// update applies one sweep and returns what changed, in key order.
func (t *tracker) update(entries []Entry, at Stamp) []Change {
	if t.first == nil {
		first := at
		t.first = &first
	}
	var changes []Change
	seen := make(map[Key]bool, len(entries))
	for i := range entries {
		e := entries[i]
		k := e.key()
		seen[k] = true
		old, ok := t.current[k]
		if ok && old.entry.equal(&e) {
			continue
		}
		next := &observed{entry: e, forwarding: e.forwarding(), since: at}
		if ok && sameForwarding(old.forwarding, next.forwarding) {
			next.since = old.since
		}
		t.current[k] = next
		changes = append(changes, Change{Op: "set", Key: k, Entry: &next.entry})
	}
	for k := range t.current {
		if !seen[k] {
			delete(t.current, k)
			removed := at
			t.lastRemoval = &removed
			changes = append(changes, Change{Op: "del", Key: k})
		}
	}
	slices.SortFunc(changes, func(a, b Change) int {
		switch {
		case lessKey(a.Key, b.Key):
			return -1
		case lessKey(b.Key, a.Key):
			return 1
		}
		return 0
	})
	return changes
}

// Expectation is the state a run waits for. Entries is required, so that a
// file without it cannot match trivially; an empty list with exact matching
// waits for both tables to be empty.
type Expectation struct {
	// ReferenceUnixNS, when set, is the origin of the reported drain time,
	// for example the start of the last successful update call.
	ReferenceUnixNS int64 `json:"reference_unix_ns"`
	// Match is "subset" (default: other keys are ignored) or "exact".
	Match   string           `json:"match"`
	Entries *[]ExpectedEntry `json:"entries"`
}

// ExpectedEntry is one key and the single segment list all of its traffic
// must take (see Entry.forwarding). Other fields are not compared.
type ExpectedEntry struct {
	Table    string   `json:"table"`
	VRF      uint32   `json:"vrf"`
	Prefix   string   `json:"prefix"`
	Segments []string `json:"segments"`
}

func loadExpectation(path string) (*Expectation, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var e Expectation
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if e.Entries == nil {
		return nil, fmt.Errorf("%s: entries is required", path)
	}
	if e.Match == "" {
		e.Match = "subset"
	}
	if e.Match != "subset" && e.Match != "exact" {
		return nil, fmt.Errorf("%s: match must be subset or exact", path)
	}
	seen := make(map[Key]bool, len(*e.Entries))
	for _, x := range *e.Entries {
		if x.Table != tableV4 && x.Table != tableV6 {
			return nil, fmt.Errorf("%s: unknown table %q", path, x.Table)
		}
		k := Key{Table: x.Table, VRF: x.VRF, Prefix: x.Prefix}
		if seen[k] {
			return nil, fmt.Errorf("%s: duplicate entry %+v", path, k)
		}
		seen[k] = true
	}
	return &e, nil
}

// Mismatch is one key whose forwarding differs from the expectation.
type Mismatch struct {
	Key  Key        `json:"key"`
	Want []string   `json:"want,omitempty"`
	Got  [][]string `json:"got,omitempty"` // nil: absent
}

// match compares the latest sweep with the expectation. When it matches, at
// is the first sweep from which it has matched without interruption: the
// latest sweep that gave an expected key its current forwarding or, for
// exact matching, removed any key. A removed key that is expected again
// was re-added after its removal, and one that is not expected and still
// present prevents the match, so the latest removal of any key is exact.
func (t *tracker) match(e *Expectation, limit int) (ok bool, at Stamp, mismatches int, sample []Mismatch) {
	if t.first != nil {
		at = *t.first
	}
	note := func(m Mismatch) {
		mismatches++
		if len(sample) < limit {
			sample = append(sample, m)
		}
	}
	expected := make(map[Key]bool, len(*e.Entries))
	for _, x := range *e.Entries {
		k := Key{Table: x.Table, VRF: x.VRF, Prefix: x.Prefix}
		expected[k] = true
		cur, present := t.current[k]
		if !present {
			note(Mismatch{Key: k, Want: x.Segments})
			continue
		}
		got := cur.forwarding
		if len(got) != 1 || !slices.Equal(got[0], x.Segments) {
			note(Mismatch{Key: k, Want: x.Segments, Got: got})
			continue
		}
		at = later(at, cur.since)
	}
	if e.Match == "exact" {
		for k, cur := range t.current {
			if !expected[k] {
				note(Mismatch{Key: k, Got: cur.forwarding})
			}
		}
		if t.lastRemoval != nil {
			at = later(at, *t.lastRemoval)
		}
	}
	slices.SortFunc(sample, func(a, b Mismatch) int {
		if lessKey(a.Key, b.Key) {
			return -1
		}
		return 1
	})
	return mismatches == 0, at, mismatches, sample
}

func later(a, b Stamp) Stamp {
	if b.Sweep > a.Sweep {
		return b
	}
	return a
}

// Result is written once an expectation is resolved.
type Result struct {
	Matched  bool   `json:"matched"`
	TimedOut bool   `json:"timed_out"`
	Error    string `json:"error,omitempty"`
	// Observed is the first sweep from which the state matched. The change
	// completed in (Observed.PrevStartUnix, Observed.EndUnixNS].
	Observed        *Stamp `json:"observed,omitempty"`
	ReferenceUnixNS int64  `json:"reference_unix_ns,omitempty"`
	// DrainNS is Observed.EndUnixNS - ReferenceUnixNS, the upper bound.
	DrainNS *int64 `json:"drain_ns,omitempty"`
	// DrainLowerNS is Observed.PrevStartUnix - ReferenceUnixNS.
	DrainLowerNS      *int64     `json:"drain_lower_ns,omitempty"`
	ExpectedEntries   int        `json:"expected_entries"`
	Match             string     `json:"match"`
	Mismatched        int        `json:"mismatched"`
	MismatchSample    []Mismatch `json:"mismatch_sample,omitempty"`
	LoadedUnixNS      int64      `json:"loaded_unix_ns"`
	ResolvedUnixNS    int64      `json:"resolved_unix_ns"`
	Sweeps            uint64     `json:"sweeps"`
	IntervalNS        int64      `json:"interval_ns"`
	MaxSweepNS        int64      `json:"max_sweep_ns"`
	ReadMethod        string     `json:"read_method"`
	ExpectationSource string     `json:"expectation"`
}

func newResult(e *Expectation, ok bool, at Stamp, mismatches int, sample []Mismatch) Result {
	r := Result{Matched: ok, Match: e.Match, ExpectedEntries: len(*e.Entries), Mismatched: mismatches,
		MismatchSample: sample, ReferenceUnixNS: e.ReferenceUnixNS}
	if !ok {
		return r
	}
	r.Observed = &at
	if e.ReferenceUnixNS > 0 {
		drain := at.EndUnixNS - e.ReferenceUnixNS
		r.DrainNS = &drain
		if at.PrevStartUnix > 0 {
			lower := at.PrevStartUnix - e.ReferenceUnixNS
			r.DrainLowerNS = &lower
		}
	}
	return r
}

// writeJSONAtomic publishes a complete file with rename, so a reader that
// polls for it never sees a partial document.
func writeJSONAtomic(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(raw, '\n'))
	serr, cerr := f.Sync(), f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
