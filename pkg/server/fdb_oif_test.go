package server

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A static entry is never replaced by learning, so one whose oif names no
// interface redirected the MAC's frames to nowhere until it was deleted.
// The check runs before any map write (the server has no maps here).
func TestFdbCreateRefusesMissingOif(t *testing.T) {
	for _, tc := range []struct {
		name string
		oif  uint32
	}{
		{"oif omitted", 0},
		{"no such interface", 4242},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewFdbServer(nil)
			s.linkExists = func(ifindex uint32) error {
				if ifindex == 4242 {
					return errors.New("no such interface")
				}
				t.Errorf("looked up ifindex %d", ifindex)
				return nil
			}
			_, err := s.FdbCreate(context.Background(), connect.NewRequest(&v1.FdbCreateRequest{
				BdId: 10, Mac: "aa:bb:cc:dd:ee:01", Oif: tc.oif,
			}))
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("err = %v, want InvalidArgument", err)
			}
		})
	}
}
