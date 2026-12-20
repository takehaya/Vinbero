package server

import (
	"context"
	"errors"
	"math"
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
		want connect.Code
	}{
		{"oif omitted", 0, connect.CodeInvalidArgument},
		{"no such interface", 4242, connect.CodeInvalidArgument},
		{"past the kernel's ifindex", math.MaxInt32 + 1, connect.CodeInvalidArgument},
		{"failed lookup", 4243, connect.CodeInternal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewFdbServer(nil)
			s.linkExists = func(ifindex uint32) error {
				switch ifindex {
				case 4242:
					return errLinkNotFound
				case 4243:
					return errors.New("too many open files")
				}
				t.Errorf("looked up ifindex %d", ifindex)
				return nil
			}
			_, err := s.FdbCreate(context.Background(), connect.NewRequest(&v1.FdbCreateRequest{
				BdId: 10, Mac: "aa:bb:cc:dd:ee:01", Oif: tc.oif,
			}))
			if connect.CodeOf(err) != tc.want {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// The real lookup: ifindex 1 is the loopback device, and no host has the
// largest ifindex.
func TestInterfaceExists(t *testing.T) {
	if err := interfaceExists(1); err != nil {
		t.Errorf("ifindex 1: %v", err)
	}
	if err := interfaceExists(math.MaxInt32); !errors.Is(err, errLinkNotFound) {
		t.Errorf("ifindex %d: %v, want errLinkNotFound", math.MaxInt32, err)
	}
}
