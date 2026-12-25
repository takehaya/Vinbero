package cplane

import (
	"context"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

func manyResults(n int, d v1.PluginEventDisposition) *v1.PluginEventStatus {
	st := &v1.PluginEventStatus{}
	for i := range n {
		st.Results = append(st.Results, &v1.PluginEventResult{Sequence: uint64(i + 1), Disposition: d, Reason: "bad route"})
	}
	return st
}

// A status is cut to one result per event before it is decoded.
func TestStatusKeepsOneResultPerEvent(t *testing.T) {
	raw, err := proto.Marshal(manyResults(200_000, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE))
	if err != nil {
		t.Fatal(err)
	}
	bounded, dropped, err := boundStatusResults(raw, 2)
	if err != nil {
		t.Fatal(err)
	}
	var st v1.PluginEventStatus
	if err := proto.Unmarshal(bounded, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Results) != 2 || dropped != 200_000-2 || st.Results[1].GetSequence() != 2 {
		t.Fatalf("kept %d results, left out %d", len(st.Results), dropped)
	}
	other := protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 1)
	if kept, _, err := boundStatusResults(append(other, bounded...), 5); err != nil || len(kept) != len(bounded) {
		t.Fatalf("a field other than results was kept: %d bytes of %d, %v", len(kept), len(bounded), err)
	}
	if _, _, err := boundStatusResults([]byte{0x0a, 0x05}, 1); err == nil {
		t.Fatal("a truncated status was accepted")
	}
}

// The worker hands the manager no more results than the batch had events,
// and one for the batch: the SDK's resolver reports a spent work budget
// after a result for each event.
func TestWorkerDecodesNoMoreResultsThanEvents(t *testing.T) {
	st := manyResults(3, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE)
	st.Results = append(st.Results, &v1.PluginEventResult{Disposition: v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE})
	st.Results = append(st.Results, manyResults(1000, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE).Results...)
	raw, err := proto.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan *v1.PluginEventStatus, 1)
	w := &worker{name: "p", logger: zap.NewNop(),
		handler:  func(context.Context, []byte) ([]byte, error) { return raw, nil },
		onStatus: func(st *v1.PluginEventStatus) { got <- st }}
	w.deliver(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Sequence: 1}, {Sequence: 2}, {Sequence: 3}}})
	res := (<-got).GetResults()
	if len(res) != 4 || res[3].GetDisposition() != v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE {
		t.Fatalf("the manager was given %d results for 3 events, want the 3 and the batch's", len(res))
	}
}

// The first INPUT_INCOMPLETE is kept past the cap: a plugin with two views
// reports up to two results per event, the incomplete input last.
func TestStatusKeepsAnInputIncompletePastTheCap(t *testing.T) {
	st := manyResults(6, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE)
	st.Results = append(st.Results,
		&v1.PluginEventResult{Disposition: v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE, Reason: "budget"},
		&v1.PluginEventResult{Disposition: v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE})
	raw, err := proto.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	bounded, dropped, err := boundStatusResults(raw, 4)
	if err != nil {
		t.Fatal(err)
	}
	var got v1.PluginEventStatus
	if err := proto.Unmarshal(bounded, &got); err != nil {
		t.Fatal(err)
	}
	res := got.GetResults()
	if len(res) != 5 || dropped != 3 || res[4].GetReason() != "budget" {
		t.Fatalf("kept %d results (left out %d), want the 4 and the first INPUT_INCOMPLETE", len(res), dropped)
	}
}

// A malformed status is ignored without being decoded: the decoder would
// allocate every result before the fault at its end.
func TestAMalformedStatusIsNotDecoded(t *testing.T) {
	raw, err := proto.Marshal(manyResults(1000, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE))
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, 0x0a)
	got := make(chan int, 1)
	w := &worker{name: "p", logger: zap.NewNop(),
		handler:  func(context.Context, []byte) ([]byte, error) { return raw, nil },
		onStatus: func(st *v1.PluginEventStatus) { got <- len(st.GetResults()) }}
	if !w.deliver(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Sequence: 1}}}) {
		t.Fatal("a handled batch with a malformed status counted as a failure")
	}
	if n := <-got; n != 0 {
		t.Fatalf("the manager was given %d results of a malformed status", n)
	}
	w.onStatus = func(*v1.PluginEventStatus) {}
	batch := &v1.PluginEventBatch{Events: []*v1.PluginEvent{{Sequence: 1}}}
	if allocs := testing.AllocsPerRun(5, func() { w.deliver(batch) }); allocs > 100 {
		t.Fatalf("a malformed status of 1000 results allocated %v times", allocs)
	}
}

// Quarantined events of a batch are counted and said in one line.
func TestQuarantinedEventsOfABatchAreOneLine(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	m := &Manager{logger: zap.New(core)}
	p := &plugin{name: "p", counters: newCounters()}
	m.reportStatus(p, manyResults(1000, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE))
	m.reportStatus(p, manyResults(1000, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE))
	if q, _, _, _ := p.counters.snapshot(); q != 2000 {
		t.Fatalf("quarantined = %d, want 2000", q)
	}
	if logs.Len() != 1 {
		t.Fatalf("two batches of 1000 quarantined events wrote %d lines, want 1", logs.Len())
	}
}

// INPUT_INCOMPLETE results of one status fail the input once: each failure
// removes the outputs again under the lock every plugin shares.
func TestInputIncompleteResultsOfAStatusFailTheInputOnce(t *testing.T) {
	m, _, _ := customInputManager(t, BackendNative, customInputPolicy(1, 2))
	m.mu.Lock()
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	p.ops.mu.Lock()
	before := p.ops.inputEpoch
	p.ops.mu.Unlock()
	m.reportStatus(p, manyResults(1000, v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE))
	p.ops.mu.Lock()
	after := p.ops.inputEpoch
	p.ops.mu.Unlock()
	if after-before != 1 {
		t.Fatalf("one status failed the input %d times", after-before)
	}
}

// A buffer limit below the SDK's chunk is said when the manager starts.
func TestABufferLimitBelowTheSDKChunkIsSaid(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	m, err := NewManager(ManagerConfig{Source: newFakeSource(), Claims: newFakeClaims(), Headend: newFakeHeadendOps(),
		Logger: zap.New(core), DefaultLimits: wasm.Limits{MaxBufferBytes: 16 << 10}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	if logs.FilterMessageSnippet("max_buffer_bytes").Len() != 1 {
		t.Fatalf("lines: %v", logs.All())
	}
}
