package netlinkwatch

import (
	"errors"
	"testing"

	"go.uber.org/zap"
)

// A message another process sends to the route group changed no table: the
// watcher records the error and reads nothing again. An event the library
// could not decode has every table read again.
func TestRouteSubErrorResyncsOnlyForSkippedEvents(t *testing.T) {
	w := NewRouteWatcher(nil, zap.NewNop())
	w.settleDelay = 0
	w.onRouteSubError(errors.New("Wrong sender portid 2848495606, expected 0"))
	if p := w.takePending(); p.all || p.mode != syncRemove {
		t.Errorf("after a message of another process: all %v, mode %v; want no resync", p.all, p.mode)
	}
	w.onRouteSubError(errors.New("invalid route attribute"))
	if p := w.takePending(); !p.all || p.mode != syncAddAll {
		t.Errorf("after an event not decoded: all %v, mode %v; want a resync of every table", p.all, p.mode)
	}
}
