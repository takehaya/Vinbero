package cplane

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// An input failure without a reason still holds the input until a replay
// after it: a replay that was running when it came is not published.
func TestInputFailureWithoutAReasonHoldsTheInput(t *testing.T) {
	p, _ := compositionOps(t)
	p.beginInputReplay()
	if err := p.failInput(""); err != nil {
		t.Fatal(err)
	}
	if _, fault, _ := p.InputState(); fault == "" {
		t.Fatal("the failure left no input fault")
	}
	if err := p.finishInputReplay(); err == nil {
		t.Fatal("the replay running at the failure was published")
	}
}

// A plugin that reports INPUT_INCOMPLETE without a reason is shown as
// having said so.
func TestInputIncompleteWithoutAReasonIsNamed(t *testing.T) {
	m, _, _ := customInputManager(t, BackendNative, customInputPolicy(1, 2))
	m.mu.Lock()
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	m.reportStatus(p, &v1.PluginEventStatus{Results: []*v1.PluginEventResult{{
		Disposition: v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE,
	}}})
	st, _ := m.StatsFor("custom-behavior")
	if st.InputReady || !strings.Contains(st.InputFault, "the plugin reported its input incomplete") {
		t.Fatalf("ready %v, fault %q; want the plugin's report named", st.InputReady, st.InputFault)
	}
	if _, ok := p.ops.inputRecoveryAt(); !ok {
		t.Fatal("no replay was scheduled to recover the input")
	}
}
