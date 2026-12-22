package server

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// Get and Delete act on the entry of exactly the prefix named. The LPM
// lookup answered a Get for 10.1.0.0/16 with the 10.0.0.0/8 entry under
// the name 10.1.0.0/16, so a caller checking before a create skipped it,
// and a Delete of a prefix with no entry reported it deleted while the
// covering entry went on matching its packets.
func TestHeadendGetAndDeleteExactPrefix(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)

	type family struct {
		name           string
		create         func(prefix string) error
		get            func(prefix string) error
		del            func(prefix string) (*v1.OperationError, []string, error)
		broad, covered string
	}
	v4 := NewHeadendv4Server(m, nil)
	v6 := NewHeadendv6Server(m, nil)
	for _, f := range []family{
		{
			name: "v4", broad: "10.0.0.0/8", covered: "10.1.0.0/16",
			create: func(p string) error {
				resp, err := v4.Headendv4Create(ctx, connect.NewRequest(&v1.Headendv4CreateRequest{Headendv4S: []*v1.Headendv4{
					{Mode: hEncaps, TriggerPrefix: p, SrcAddr: "fc00::1", Segments: segs("fc00:2::1")}}}))
				if err == nil && len(resp.Msg.Errors) > 0 {
					return fmt.Errorf("create %s: %v", p, resp.Msg.Errors)
				}
				return err
			},
			get: func(p string) error {
				_, err := v4.Headendv4Get(ctx, connect.NewRequest(&v1.Headendv4GetRequest{TriggerPrefix: p}))
				return err
			},
			del: func(p string) (*v1.OperationError, []string, error) {
				resp, err := v4.Headendv4Delete(ctx, connect.NewRequest(&v1.Headendv4DeleteRequest{TriggerPrefixes: []string{p}}))
				if err != nil {
					return nil, nil, err
				}
				if len(resp.Msg.Errors) > 0 {
					return resp.Msg.Errors[0], resp.Msg.DeletedTriggerPrefixes, nil
				}
				return nil, resp.Msg.DeletedTriggerPrefixes, nil
			},
		},
		{
			name: "v6", broad: "2001:db8::/32", covered: "2001:db8:1::/48",
			create: func(p string) error {
				resp, err := v6.Headendv6Create(ctx, connect.NewRequest(&v1.Headendv6CreateRequest{Headendv6S: []*v1.Headendv6{
					{Mode: hEncaps, TriggerPrefix: p, SrcAddr: "fc00::1", Segments: segs("fc00:2::1")}}}))
				if err == nil && len(resp.Msg.Errors) > 0 {
					return fmt.Errorf("create %s: %v", p, resp.Msg.Errors)
				}
				return err
			},
			get: func(p string) error {
				_, err := v6.Headendv6Get(ctx, connect.NewRequest(&v1.Headendv6GetRequest{TriggerPrefix: p}))
				return err
			},
			del: func(p string) (*v1.OperationError, []string, error) {
				resp, err := v6.Headendv6Delete(ctx, connect.NewRequest(&v1.Headendv6DeleteRequest{TriggerPrefixes: []string{p}}))
				if err != nil {
					return nil, nil, err
				}
				if len(resp.Msg.Errors) > 0 {
					return resp.Msg.Errors[0], resp.Msg.DeletedTriggerPrefixes, nil
				}
				return nil, resp.Msg.DeletedTriggerPrefixes, nil
			},
		},
	} {
		t.Run(f.name, func(t *testing.T) {
			if err := f.create(f.broad); err != nil {
				t.Fatal(err)
			}
			if err := f.get(f.covered); connect.CodeOf(err) != connect.CodeNotFound {
				t.Errorf("Get(%s) with only %s present: err = %v, want NotFound", f.covered, f.broad, err)
			}
			opErr, deleted, err := f.del(f.covered)
			if err != nil {
				t.Fatal(err)
			}
			if opErr == nil || !isNotFound(opErr) || len(deleted) != 0 {
				t.Errorf("Delete(%s): error %v, deleted %v; want a not-found error", f.covered, opErr, deleted)
			}
			if err := f.get(f.broad); err != nil {
				t.Errorf("Get(%s) after deleting %s: %v", f.broad, f.covered, err)
			}
			opErr, deleted, err = f.del(f.broad)
			if err != nil {
				t.Fatal(err)
			}
			if opErr != nil || len(deleted) != 1 {
				t.Errorf("Delete(%s): error %v, deleted %v; want it deleted", f.broad, opErr, deleted)
			}
			if err := f.get(f.broad); connect.CodeOf(err) != connect.CodeNotFound {
				t.Errorf("Get(%s) after its delete: err = %v, want NotFound", f.broad, err)
			}
		})
	}
}
