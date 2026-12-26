package bpf

import (
	"errors"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// The BUM sync and the next-hop keeper rebuild after a route event the
// library skipped for want of a decoder, not after a message another process
// sent to the route group.
func TestRouteSubErrorSkipsOtherSenders(t *testing.T) {
	r := &routeSub{skipped: make(chan struct{}, 1)}
	st := netlinksub.New(zap.NewNop(), "test")
	r.onError(st, errors.New("Wrong sender portid 2848495606, expected 0"))
	select {
	case <-r.skipped:
		t.Error("a message of another process asked for a rebuild")
	default:
	}
	r.onError(st, errors.New("invalid route attribute"))
	select {
	case <-r.skipped:
	default:
		t.Error("an event not decoded asked for no rebuild")
	}
}
