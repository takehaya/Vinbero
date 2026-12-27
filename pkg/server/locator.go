package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/locator"
	"google.golang.org/protobuf/proto"
)

// LocatorServer is the Connect RPC handler for LocatorService. It is a
// thin adapter over locator.Manager; the manager owns lifecycle, the
// handler owns proto translation and error mapping.
type LocatorServer struct {
	changed     func(string)
	withRemoval func(func() error) error
	mgr         *locator.Manager
	// add registers a locator. SidFunctionService supplies a version that
	// also claims the CSIDs of uA entries already installed inside it,
	// under its own lock so a concurrent SidFunctionCreate cannot take one
	// in between. nil falls back to a plain Manager.Add.
	add func(*locator.Locator) error
	// del removes a locator. SidFunctionService supplies a version that
	// also refuses (unless forced) while a uN/uT-shaped SID entry uses the
	// locator's own prefix as its trigger -- such entries hold no
	// allocation binding, so Manager.Delete alone cannot see them. nil
	// falls back to a plain Manager.Delete.
	del func(name string, force bool) error
}

func NewLocatorServer(mgr *locator.Manager, add func(*locator.Locator) error, del func(string, bool) error) *LocatorServer {
	return &LocatorServer{mgr: mgr, add: add, del: del}
}

func (s *LocatorServer) deleteLocator(name string, force bool) error {
	remove := func() error {
		del := s.del
		if del == nil {
			del = s.mgr.Delete
		}
		if err := del(name, force); err != nil {
			return err
		}
		if s.changed != nil {
			s.changed(name)
		}
		return nil
	}
	if s.withRemoval != nil {
		return s.withRemoval(remove)
	}
	return remove()
}

func (s *LocatorServer) addLocator(loc *locator.Locator) error {
	if s.add != nil {
		return s.add(loc)
	}
	return s.mgr.Add(loc)
}

func (s *LocatorServer) LocatorCreate(
	_ context.Context,
	req *connect.Request[v1.LocatorCreateRequest],
) (*connect.Response[v1.LocatorCreateResponse], error) {
	resp := &v1.LocatorCreateResponse{
		Created: make([]*v1.Locator, 0),
		Errors:  make([]*v1.OperationError, 0),
	}
	for _, in := range req.Msg.Locators {
		loc, err := protoToLocator(in)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: in.GetName(),
				Reason:        err.Error(),
			})
			continue
		}
		if err := s.addLocator(&loc); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: in.GetName(),
				Reason:        err.Error(),
			})
			continue
		}
		// Echo the STORED locator, not the request: Manager.Add normalizes
		// host bits out of the prefix, and the response must match what
		// Get/List and locator_ref will actually see.
		if s.changed != nil {
			s.changed(loc.Name)
		}
		resp.Created = append(resp.Created, locatorToProto(&loc))
	}
	return connect.NewResponse(resp), nil
}

func (s *LocatorServer) LocatorDelete(
	_ context.Context,
	req *connect.Request[v1.LocatorDeleteRequest],
) (*connect.Response[v1.LocatorDeleteResponse], error) {
	resp := &v1.LocatorDeleteResponse{
		DeletedNames: make([]string, 0),
		Errors:       make([]*v1.OperationError, 0),
	}
	force := req.Msg.GetForce()
	for _, name := range req.Msg.Names {
		if err := s.deleteLocator(name, force); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: name,
				Reason:        err.Error(),
			})
			continue
		}
		resp.DeletedNames = append(resp.DeletedNames, name)
	}
	return connect.NewResponse(resp), nil
}

func (s *LocatorServer) LocatorList(
	_ context.Context,
	_ *connect.Request[v1.LocatorListRequest],
) (*connect.Response[v1.LocatorListResponse], error) {
	locs := s.mgr.List()
	out := make([]*v1.Locator, 0, len(locs))
	for i := range locs {
		out = append(out, locatorToProto(&locs[i]))
	}
	return connect.NewResponse(&v1.LocatorListResponse{Locators: out}), nil
}

func (s *LocatorServer) LocatorGet(
	_ context.Context,
	req *connect.Request[v1.LocatorGetRequest],
) (*connect.Response[v1.LocatorGetResponse], error) {
	loc, ok := s.mgr.Get(req.Msg.Name)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("locator not found"))
	}
	return connect.NewResponse(&v1.LocatorGetResponse{Locator: locatorToProto(&loc)}), nil
}

func protoToLocator(in *v1.Locator) (locator.Locator, error) {
	prefix, err := netip.ParsePrefix(in.GetPrefix())
	if err != nil {
		return locator.Locator{}, err
	}
	// proto fields are uint32 but the locator struct stores them as uint8
	// (max 128 bits in an IPv6 SID, plus a small safety margin). Reject
	// values that would silently truncate so a typo like block_len=384
	// cannot wrap to a valid-looking 128.
	for _, f := range []struct {
		name string
		v    uint32
	}{
		{"block_len", in.GetBlockLen()},
		{"node_len", in.GetNodeLen()},
		{"function_len", in.GetFunctionLen()},
		{"argument_len", in.GetArgumentLen()},
	} {
		if f.v > 255 {
			return locator.Locator{}, fmt.Errorf("%s=%d exceeds uint8 range", f.name, f.v)
		}
	}
	loc := locator.Locator{
		Name:              in.GetName(),
		Prefix:            prefix,
		BlockLen:          uint8(in.GetBlockLen()),
		NodeLen:           uint8(in.GetNodeLen()),
		FunctionLen:       uint8(in.GetFunctionLen()),
		ArgumentLen:       uint8(in.GetArgumentLen()),
		Behavior:          protoToBehavior(in.GetBehavior()),
		FunctionAutoStart: in.GetFunctionAutoStart(),
		FunctionAutoEnd:   in.GetFunctionAutoEnd(),
	}
	// A request that sets neither bound gets the default of the behavior;
	// one that sets either keeps what it set, an unset one being 0, so an
	// explicit 0 and 0 still means no automatic allocation.
	if in.FunctionAutoStart == nil && in.FunctionAutoEnd == nil {
		loc.FunctionAutoStart, loc.FunctionAutoEnd = locator.DefaultFunctionAutoRange(loc.Behavior, loc.FunctionLen)
	}
	return loc, nil
}

func locatorToProto(loc *locator.Locator) *v1.Locator {
	return &v1.Locator{
		Name:              loc.Name,
		Prefix:            loc.Prefix.String(),
		BlockLen:          uint32(loc.BlockLen),
		NodeLen:           uint32(loc.NodeLen),
		FunctionLen:       uint32(loc.FunctionLen),
		ArgumentLen:       uint32(loc.ArgumentLen),
		Behavior:          behaviorToProto(loc.Behavior),
		FunctionAutoStart: proto.Uint32(loc.FunctionAutoStart),
		FunctionAutoEnd:   proto.Uint32(loc.FunctionAutoEnd),
	}
}

func protoToBehavior(b v1.LocatorBehaviorMode) locator.Behavior {
	switch b {
	case v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC:
		return locator.BehaviorClassic
	case v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID:
		return locator.BehaviorUSID
	case v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_REPLACE_CSID:
		return locator.BehaviorReplaceCSID
	default:
		return locator.BehaviorUnspecified
	}
}

func behaviorToProto(b locator.Behavior) v1.LocatorBehaviorMode {
	switch b {
	case locator.BehaviorClassic:
		return v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC
	case locator.BehaviorUSID:
		return v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID
	case locator.BehaviorReplaceCSID:
		return v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_REPLACE_CSID
	default:
		return v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_UNSPECIFIED
	}
}
