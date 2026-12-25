package plugin_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf/btf"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/sdk/go/plugin"
)

// demoAux mirrors this C aux struct, following the rules in the package doc
// (fixed size, C field order, JSON tags equal to the BTF member names):
//
//	struct demo_aux {
//	    __u32 limit;   // 0
//	    __u16 port;    // 4
//	    __u8  proto;   // 6
//	    __u8  _pad0;   // 7
//	    __s32 delta;   // 8
//	    __u8  tag[4];  // 12
//	    __u64 bytes;   // 16
//	};                 // 24 bytes
type demoAux struct {
	Limit uint32  `json:"limit"`
	Port  uint16  `json:"port"`
	Proto uint8   `json:"proto"`
	_     uint8   // C padding byte
	Delta int32   `json:"delta"`
	Tag   [4]byte `json:"tag"`
	Bytes uint64  `json:"bytes"`
}

// demoAuxBTF is the BTF the daemon would load for struct demo_aux.
func demoAuxBTF() *btf.Struct {
	u8 := &btf.Int{Name: "__u8", Size: 1, Encoding: btf.Unsigned}
	return &btf.Struct{
		Name: "demo_aux",
		Size: 24,
		Members: []btf.Member{
			{Name: "limit", Type: &btf.Int{Name: "__u32", Size: 4, Encoding: btf.Unsigned}, Offset: 0},
			{Name: "port", Type: &btf.Int{Name: "__u16", Size: 2, Encoding: btf.Unsigned}, Offset: 32},
			{Name: "proto", Type: u8, Offset: 48},
			{Name: "_pad0", Type: u8, Offset: 56},
			{Name: "delta", Type: &btf.Int{Name: "__s32", Size: 4, Encoding: btf.Signed}, Offset: 64},
			{Name: "tag", Type: &btf.Array{Type: u8, Nelems: 4}, Offset: 96},
			{Name: "bytes", Type: &btf.Int{Name: "__u64", Size: 8, Encoding: btf.Unsigned}, Offset: 128},
		},
	}
}

// fakeAuxServer stands in for the daemon's PluginService without a network.
// Like pkg/server it turns a JSON payload into bytes with EncodePluginAux and
// the aux type's BTF, stores a raw payload as given, answers Get with the
// whole SidAuxPluginRawMax-byte slot (as MapOperations.GetPluginAux does), and
// reports the owner tag derived from the request's (map_type, slot).
type fakeAuxServer struct {
	vinberov1connect.PluginServiceClient // methods the SDK must not call panic

	auxType  *btf.Struct
	err      error  // returned by every call when set
	owner    string // reported owner when ownerSet
	ownerSet bool

	next    uint32
	entries map[uint32][]byte

	allocs  []*v1.PluginAuxAllocRequest
	updates []*v1.PluginAuxUpdateRequest
	gets    []*v1.PluginAuxGetRequest
	frees   []*v1.PluginAuxFreeRequest
}

func newFakeAuxServer() *fakeAuxServer {
	return &fakeAuxServer{auxType: demoAuxBTF(), entries: map[uint32][]byte{}}
}

func (f *fakeAuxServer) encode(raw []byte, js string) ([]byte, error) {
	if len(raw) > 0 {
		return raw, nil
	}
	dec := json.NewDecoder(strings.NewReader(js))
	dec.UseNumber()
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	b, err := server.EncodePluginAux(f.auxType, payload)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return b, nil
}

func (f *fakeAuxServer) PluginAuxAlloc(_ context.Context, req *connect.Request[v1.PluginAuxAllocRequest]) (*connect.Response[v1.PluginAuxAllocResponse], error) {
	f.allocs = append(f.allocs, req.Msg)
	if f.err != nil {
		return nil, f.err
	}
	b, err := f.encode(req.Msg.GetRaw(), req.Msg.GetJson())
	if err != nil {
		return nil, err
	}
	f.next++
	f.entries[f.next] = b
	return connect.NewResponse(&v1.PluginAuxAllocResponse{Index: f.next}), nil
}

func (f *fakeAuxServer) PluginAuxUpdate(_ context.Context, req *connect.Request[v1.PluginAuxUpdateRequest]) (*connect.Response[v1.PluginAuxUpdateResponse], error) {
	f.updates = append(f.updates, req.Msg)
	if f.err != nil {
		return nil, f.err
	}
	if _, ok := f.entries[req.Msg.Index]; !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("index %d not allocated", req.Msg.Index))
	}
	b, err := f.encode(req.Msg.GetRaw(), req.Msg.GetJson())
	if err != nil {
		return nil, err
	}
	f.entries[req.Msg.Index] = b
	return connect.NewResponse(&v1.PluginAuxUpdateResponse{}), nil
}

func (f *fakeAuxServer) PluginAuxGet(_ context.Context, req *connect.Request[v1.PluginAuxGetRequest]) (*connect.Response[v1.PluginAuxGetResponse], error) {
	f.gets = append(f.gets, req.Msg)
	if f.err != nil {
		return nil, f.err
	}
	b, ok := f.entries[req.Msg.Index]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("index %d not allocated", req.Msg.Index))
	}
	slot := make([]byte, bpf.SidAuxPluginRawMax)
	copy(slot, b)
	owner := bpf.AuxOwnerPluginTag(req.Msg.MapType, req.Msg.Slot)
	if f.ownerSet {
		owner = f.owner
	}
	return connect.NewResponse(&v1.PluginAuxGetResponse{Raw: slot, Owner: owner}), nil
}

func (f *fakeAuxServer) PluginAuxFree(_ context.Context, req *connect.Request[v1.PluginAuxFreeRequest]) (*connect.Response[v1.PluginAuxFreeResponse], error) {
	f.frees = append(f.frees, req.Msg)
	if f.err != nil {
		return nil, f.err
	}
	if _, ok := f.entries[req.Msg.Index]; !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("index %d not allocated", req.Msg.Index))
	}
	delete(f.entries, req.Msg.Index)
	return connect.NewResponse(&v1.PluginAuxFreeResponse{}), nil
}

// A value written with Alloc / Update comes back unchanged from Get after the
// daemon's BTF encoder has laid it out: the JSON tags reach the right BTF
// members and Get decodes the C layout in the encoder's byte order.
func TestPluginAuxRoundTripThroughServerEncoder(t *testing.T) {
	values := []demoAux{
		{},
		{Limit: 100, Port: 8080, Proto: 17, Delta: -5, Tag: [4]byte{0xde, 0xad, 0xbe, 0xef}, Bytes: 1 << 40},
		{Limit: math.MaxUint32, Port: math.MaxUint16, Proto: math.MaxUint8, Delta: math.MinInt32, Tag: [4]byte{1, 2, 3, 4}, Bytes: math.MaxInt64},
		{Delta: math.MaxInt32, Bytes: 1},
	}
	ctx := context.Background()
	for i, want := range values {
		t.Run(fmt.Sprintf("value %d", i), func(t *testing.T) {
			srv := newFakeAuxServer()
			aux := plugin.NewPluginAux[demoAux](srv, "endpoint", 32)

			idx, err := aux.Alloc(ctx, want)
			if err != nil {
				t.Fatalf("Alloc: %v", err)
			}
			if idx != srv.next {
				t.Fatalf("Alloc returned index %d, server allocated %d", idx, srv.next)
			}
			got, err := aux.Get(ctx, idx)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if got != want {
				t.Errorf("Get after Alloc = %+v, want %+v", got, want)
			}

			next := want
			next.Limit ^= 0x5a5a5a5a
			next.Tag[3] ^= 0xff
			next.Delta = -next.Delta / 2
			if err := aux.Update(ctx, idx, next); err != nil {
				t.Fatalf("Update: %v", err)
			}
			if got, err = aux.Get(ctx, idx); err != nil || got != next {
				t.Errorf("Get after Update = (%+v, %v), want %+v", got, err, next)
			}

			if err := aux.Free(ctx, idx); err != nil {
				t.Fatalf("Free: %v", err)
			}
			if _, ok := srv.entries[idx]; ok {
				t.Errorf("Free(%d) did not release the entry", idx)
			}
		})
	}
}

// Every call names the (map_type, slot) the helper was bound to, plus the
// index where one applies; the server derives the owner tag from that pair.
// Payloads go as JSON so the server can lay them out with the aux BTF.
func TestPluginAuxRequestsCarryBinding(t *testing.T) {
	ctx := context.Background()
	srv := newFakeAuxServer()
	a := plugin.NewPluginAux[demoAux](srv, "endpoint", 32)
	b := plugin.NewPluginAux[demoAux](srv, "headend_v4", 17)

	ia, err := a.Alloc(ctx, demoAux{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	ib, err := b.Alloc(ctx, demoAux{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Update(ctx, ia, demoAux{Limit: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ctx, ib); err != nil {
		t.Fatal(err)
	}
	if err := a.Free(ctx, ia); err != nil {
		t.Fatal(err)
	}

	type call struct {
		rpc     string
		mapType string
		slot    uint32
		index   uint32
		json    string
		raw     []byte
	}
	var got []call
	for _, r := range srv.allocs {
		got = append(got, call{"alloc", r.MapType, r.Slot, 0, r.GetJson(), r.GetRaw()})
	}
	for _, r := range srv.updates {
		got = append(got, call{"update", r.MapType, r.Slot, r.Index, r.GetJson(), r.GetRaw()})
	}
	for _, r := range srv.gets {
		got = append(got, call{"get", r.MapType, r.Slot, r.Index, "", nil})
	}
	for _, r := range srv.frees {
		got = append(got, call{"free", r.MapType, r.Slot, r.Index, "", nil})
	}
	want := []call{
		{"alloc", "endpoint", 32, 0, `{"limit":1,"port":0,"proto":0,"delta":0,"tag":[0,0,0,0],"bytes":0}`, nil},
		{"alloc", "headend_v4", 17, 0, `{"limit":2,"port":0,"proto":0,"delta":0,"tag":[0,0,0,0],"bytes":0}`, nil},
		{"update", "endpoint", 32, ia, `{"limit":3,"port":0,"proto":0,"delta":0,"tag":[0,0,0,0],"bytes":0}`, nil},
		{"get", "headend_v4", 17, ib, "", nil},
		{"free", "endpoint", 32, ia, "", nil},
	}
	if len(got) != len(want) {
		t.Fatalf("server saw %d calls, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.rpc != w.rpc || g.mapType != w.mapType || g.slot != w.slot || g.index != w.index || g.json != w.json || g.raw != nil {
			t.Errorf("call %d = %+v, want %+v", i, g, w)
		}
	}
}

// Get refuses bytes whose owner tag names another slot, but accepts the
// legacy unversioned tag an entry allocated by an older daemon still carries.
func TestPluginAuxGetChecksOwner(t *testing.T) {
	const want = `"plugin:v1:endpoint:32"`
	tests := []struct {
		name    string
		owner   string
		wantErr bool
	}{
		{"versioned tag of this slot", bpf.AuxOwnerPluginTag("endpoint", 32), false},
		{"legacy unversioned tag of this slot", "plugin:endpoint:32", false},
		{"another slot", bpf.AuxOwnerPluginTag("endpoint", 33), true},
		{"same slot number, another map", bpf.AuxOwnerPluginTag("headend_v6", 32), true},
		{"slot sharing a decimal prefix", "plugin:v1:endpoint:320", true},
		{"legacy tag of another slot", "plugin:endpoint:3", true},
		{"built-in owner", bpf.AuxOwnerBuiltin, true},
		{"unknown version", "plugin:v2:endpoint:32", true},
		{"no owner", "", true},
	}
	ctx := context.Background()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newFakeAuxServer()
			aux := plugin.NewPluginAux[demoAux](srv, "endpoint", 32)
			stored := demoAux{Limit: 7, Bytes: 9}
			idx, err := aux.Alloc(ctx, stored)
			if err != nil {
				t.Fatal(err)
			}
			srv.owner, srv.ownerSet = tc.owner, true
			got, err := aux.Get(ctx, idx)
			if !tc.wantErr {
				if err != nil || got != stored {
					t.Fatalf("Get = (%+v, %v), want (%+v, nil)", got, err, stored)
				}
				return
			}
			if err == nil {
				t.Fatalf("Get accepted owner %q: %+v", tc.owner, got)
			}
			wantMsg := fmt.Sprintf("aux at idx %d is owned by %q, expected %s", idx, tc.owner, want)
			if err.Error() != wantMsg {
				t.Errorf("error = %q, want %q", err, wantMsg)
			}
			if got != (demoAux{}) {
				t.Errorf("Get returned %+v with the owner error, want the zero value", got)
			}
		})
	}
}

// Get decodes the leading bytes of the slot into T and fails when the server
// returns fewer bytes than T needs.
func TestPluginAuxGetDecode(t *testing.T) {
	ctx := context.Background()
	full, err := server.EncodePluginAux(demoAuxBTF(), map[string]any{
		"limit": json.Number("4000000000"), "port": json.Number("443"), "proto": json.Number("6"),
		"delta": json.Number("-1"), "tag": "0a0b0c0d", "bytes": json.Number("1099511627776"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := demoAux{Limit: 4000000000, Port: 443, Proto: 6, Delta: -1, Tag: [4]byte{0x0a, 0x0b, 0x0c, 0x0d}, Bytes: 1 << 40}
	trailing := append(bytes.Clone(full), bytes.Repeat([]byte{0xff}, 8)...)

	tests := []struct {
		name    string
		raw     []byte
		want    demoAux
		wantErr string
	}{
		{"exactly sizeof(T)", full, want, ""},
		{"bytes after T in the slot are ignored", trailing, want, ""},
		{"one byte short", full[:23], demoAux{}, "decode raw: unexpected EOF"},
		{"empty", []byte{}, demoAux{}, "decode raw: EOF"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &rawGetServer{fakeAuxServer: newFakeAuxServer(), raw: tc.raw}
			aux := plugin.NewPluginAux[demoAux](fake, "endpoint", 40)
			got, err := aux.Get(ctx, 5)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("Get = (%+v, %v), want error %q", got, err, tc.wantErr)
				}
				if got != (demoAux{}) {
					t.Errorf("Get returned %+v with the decode error, want the zero value", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("Get = (%+v, %v), want %+v", got, err, tc.want)
			}
		})
	}
}

// rawGetServer answers Get with a fixed byte slice instead of a padded slot.
type rawGetServer struct {
	*fakeAuxServer
	raw []byte
}

func (r *rawGetServer) PluginAuxGet(_ context.Context, req *connect.Request[v1.PluginAuxGetRequest]) (*connect.Response[v1.PluginAuxGetResponse], error) {
	return connect.NewResponse(&v1.PluginAuxGetResponse{
		Raw:   r.raw,
		Owner: bpf.AuxOwnerPluginTag(req.Msg.MapType, req.Msg.Slot),
	}), nil
}

// RPC errors reach the caller unchanged, so connect codes such as
// PermissionDenied (cross-tenant access) stay inspectable.
func TestPluginAuxPropagatesRPCErrors(t *testing.T) {
	ctx := context.Background()
	injected := connect.NewError(connect.CodePermissionDenied, errors.New("owned by plugin:v1:endpoint:33"))
	srv := newFakeAuxServer()
	srv.err = injected
	aux := plugin.NewPluginAux[demoAux](srv, "endpoint", 32)

	idx, err := aux.Alloc(ctx, demoAux{Limit: 1})
	checkRPCErr(t, "Alloc", err, injected)
	if idx != 0 {
		t.Errorf("Alloc returned index %d with an error, want 0", idx)
	}
	checkRPCErr(t, "Update", aux.Update(ctx, 3, demoAux{}), injected)
	got, err := aux.Get(ctx, 3)
	checkRPCErr(t, "Get", err, injected)
	if got != (demoAux{}) {
		t.Errorf("Get returned %+v with an error, want the zero value", got)
	}
	checkRPCErr(t, "Free", aux.Free(ctx, 3), injected)
}

func checkRPCErr(t *testing.T, op string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s error = %v, want the RPC error %v", op, err, want)
	}
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("%s error code = %v, want %v", op, connect.CodeOf(err), connect.CodePermissionDenied)
	}
}

// A value encoding/json cannot represent fails locally, before any request
// is sent.
func TestPluginAuxMarshalErrorSendsNothing(t *testing.T) {
	type floatAux struct {
		X float64 `json:"x"`
	}
	ctx := context.Background()
	srv := newFakeAuxServer()
	aux := plugin.NewPluginAux[floatAux](srv, "endpoint", 32)

	idx, err := aux.Alloc(ctx, floatAux{X: math.NaN()})
	if err == nil || !strings.HasPrefix(err.Error(), "marshal payload: ") || idx != 0 {
		t.Errorf("Alloc(NaN) = (%d, %v), want 0 and a marshal payload error", idx, err)
	}
	if err := aux.Update(ctx, 1, floatAux{X: math.Inf(1)}); err == nil || !strings.HasPrefix(err.Error(), "marshal payload: ") {
		t.Errorf("Update(+Inf) = %v, want a marshal payload error", err)
	}
	if len(srv.allocs) != 0 || len(srv.updates) != 0 {
		t.Errorf("requests were sent for an unencodable value: %d allocs, %d updates", len(srv.allocs), len(srv.updates))
	}
}

// The size limit applies to the size of the C struct T mirrors, padding
// included. A packed mirror is smaller in C than Go lays it out.
func TestNewPluginAuxSizeLimit(t *testing.T) {
	type packedFits struct {
		A uint8
		B [31]uint64
		C [7]byte
		_ plugin.Packed
	} // 256 bytes in C; Go adds 7 after A and 1 at the end
	type paddedFits struct {
		A uint8
		B uint64
		C [240]byte
	} // 1 + 7 padding + 8 + 240 = 256
	type paddedOver struct {
		A uint8
		B uint64
		C [241]byte
	} // 257 rounded up to 264; only 250 bytes are data

	tests := []struct {
		name      string
		construct func()
		wantPanic string
	}{
		{"256 bytes", func() { plugin.NewPluginAux[[256]byte](newFakeAuxServer(), "endpoint", 32) }, ""},
		{"256 bytes including padding", func() { plugin.NewPluginAux[paddedFits](newFakeAuxServer(), "endpoint", 32) }, ""},
		{"empty struct", func() { plugin.NewPluginAux[struct{}](newFakeAuxServer(), "endpoint", 32) }, ""},
		{"256 bytes packed, more in Go", func() { plugin.NewPluginAux[packedFits](newFakeAuxServer(), "endpoint", 32) }, ""},
		{"257 bytes", func() { plugin.NewPluginAux[[257]byte](newFakeAuxServer(), "endpoint", 32) },
			"PluginAux[T] size 257 exceeds SidAuxPluginRawMax (256)"},
		{"over the limit only through padding", func() { plugin.NewPluginAux[paddedOver](newFakeAuxServer(), "endpoint", 32) },
			"PluginAux[T] size 264 exceeds SidAuxPluginRawMax (256)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				tc.construct()
			}()
			if tc.wantPanic == "" {
				if recovered != nil {
					t.Fatalf("NewPluginAux panicked: %v", recovered)
				}
				return
			}
			msg, _ := recovered.(string)
			if !strings.HasPrefix(msg, tc.wantPanic) {
				t.Fatalf("NewPluginAux panic = %v, want a message starting %q", recovered, tc.wantPanic)
			}
		})
	}
}

// A uint64 member above the int64 range survives Alloc / Update / Get: the SDK
// sends it as a plain JSON number and the daemon's encoder must take the full
// __u64 range from that form.
func TestPluginAuxUint64AboveInt64RoundTrip(t *testing.T) {
	ctx := context.Background()
	for _, v := range []uint64{1 << 63, 1<<63 + 1, 1<<64 - 1} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			srv := newFakeAuxServer()
			aux := plugin.NewPluginAux[demoAux](srv, "endpoint", 32)

			idx, err := aux.Alloc(ctx, demoAux{Bytes: v})
			if err != nil {
				t.Fatalf("Alloc: %v", err)
			}
			if got, err := aux.Get(ctx, idx); err != nil || got.Bytes != v {
				t.Fatalf("Get after Alloc = (%d, %v), want %d", got.Bytes, err, v)
			}
			if err := aux.Update(ctx, idx, demoAux{Bytes: v - 1}); err != nil {
				t.Fatalf("Update: %v", err)
			}
			if got, err := aux.Get(ctx, idx); err != nil || got.Bytes != v-1 {
				t.Fatalf("Get after Update = (%d, %v), want %d", got.Bytes, err, v-1)
			}
		})
	}
}

// flagLimitBTF is the BTF of struct { __u8 flag; __u32 limit; }: the daemon
// writes limit at byte 4, after three bytes of padding.
func flagLimitBTF() *btf.Struct {
	return &btf.Struct{
		Name: "flag_limit",
		Size: 8,
		Members: []btf.Member{
			{Name: "flag", Type: &btf.Int{Name: "__u8", Size: 1, Encoding: btf.Unsigned}, Offset: 0},
			{Name: "limit", Type: &btf.Int{Name: "__u32", Size: 4, Encoding: btf.Unsigned}, Offset: 32},
		},
	}
}

// A T whose padding is declared as a _ field reads back what the daemon
// wrote. Without that field encoding/binary would read limit from byte 1,
// so Get refuses T instead of returning a wrong value; Alloc still works.
func TestPluginAuxGetPaddedStruct(t *testing.T) {
	type declared struct {
		Flag  uint8 `json:"flag"`
		_     [3]byte
		Limit uint32 `json:"limit"`
	}
	type implicit struct {
		Flag  uint8  `json:"flag"`
		Limit uint32 `json:"limit"`
	}
	ctx := context.Background()

	srv := newFakeAuxServer()
	srv.auxType = flagLimitBTF()
	good := plugin.NewPluginAux[declared](srv, "endpoint", 32)
	idx, err := good.Alloc(ctx, declared{Flag: 1, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := good.Get(ctx, idx); err != nil || got != (declared{Flag: 1, Limit: 100}) {
		t.Errorf("Get with declared padding = (%+v, %v), want {Flag:1 Limit:100}", got, err)
	}

	bad := plugin.NewPluginAux[implicit](srv, "endpoint", 32)
	idx, err = bad.Alloc(ctx, implicit{Flag: 1, Limit: 100})
	if err != nil {
		t.Fatalf("Alloc with implicit padding: %v", err)
	}
	gets := len(srv.gets)
	got, err := bad.Get(ctx, idx)
	want := "aux type: field plugin_test.implicit.Limit starts at byte 4 in C, but encoding/binary " +
		"would read it from byte 1; declare the padding before it as a _ field"
	if err == nil || err.Error() != want {
		t.Fatalf("Get with implicit padding = (%+v, %v), want error %q", got, err, want)
	}
	if got != (implicit{}) || len(srv.gets) != gets {
		t.Errorf("Get returned %+v and made %d RPCs with the layout error, want the zero value and none", got, len(srv.gets)-gets)
	}
}

// A packed C struct puts limit right after flag, at byte 1: the daemon
// writes it there, and a T that declares plugin.Packed reads it from there.
func TestPluginAuxGetPackedStruct(t *testing.T) {
	type packed struct {
		_     plugin.Packed
		Flag  uint8  `json:"flag"`
		Limit uint32 `json:"limit"`
	}
	ctx := context.Background()
	srv := newFakeAuxServer()
	srv.auxType = flagLimitBTF()
	srv.auxType.Size = 5
	srv.auxType.Members[1].Offset = 8
	aux := plugin.NewPluginAux[packed](srv, "endpoint", 32)
	idx, err := aux.Alloc(ctx, packed{Flag: 1, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if js := srv.allocs[0].GetJson(); js != `{"flag":1,"limit":100}` {
		t.Errorf("Alloc sent %s, want the marker left out", js)
	}
	if got, err := aux.Get(ctx, idx); err != nil || got != (packed{Flag: 1, Limit: 100}) {
		t.Errorf("Get = (%+v, %v), want {Flag:1 Limit:100}", got, err)
	}
}

// Get decodes the fields of T from the offsets the C struct gives them, at
// any depth. It refuses, without an RPC and without panicking, every T that
// encoding/binary would read from other offsets, or could not read at all.
func TestPluginAuxGetLayout(t *testing.T) {
	type tail struct {
		A uint32
		B uint8
	} // C: 3 bytes of padding at the end
	type blankTail struct {
		A uint32
		B uint8
		_ [3]byte
	}
	type packedPair struct {
		_ plugin.Packed
		A uint8
		B uint32
	} // C: 5 bytes, aligned to 1
	type inPacked struct {
		X uint8
		P packedPair
		Y uint8
	}
	type inner struct {
		A uint8
		B uint16
	}
	type nested struct {
		X  uint32
		In inner
	}
	type afterTail struct {
		T tail
		C uint8
	}
	type wide struct {
		A uint32
		B uint64
	} // C puts B at byte 8 on every host, also where Go aligns uint64 to 4
	type pad struct {
		A   uint8
		pad [3]byte
		B   uint32
	}
	type withInt struct{ N int }
	type blankMember struct {
		A uint8
		_ uint32 // C: __u32 reserved, at byte 4
		B uint8
	}
	type overFill struct {
		T tail
		_ [4]byte
		D uint8
	}
	type legacyN struct {
		A uint64
		B uint8
	}
	type legacy struct {
		N legacyN
		_ [1]byte // C: __u8 r[1] at byte 16; legacy is 24 bytes
	}
	type afterLegacy struct {
		_ legacy
		_ [6]byte // binary.Read would then read X from byte 16; C has it at 24 or later
		X uint64
	}
	_ = legacy{}.N
	type ip struct {
		A uint8
		B uint32
	} // C: b at byte 4, 8 bytes, no padding at the end
	type innerPadded struct {
		N struct {
			A uint32
			_ ip // C: struct ip reserved
		}
		_ [3]byte // C: __u8 r[3], a member: N has no padding at its end
		X uint8
	}
	type blankArray struct {
		_ [2]tail
		_ [6]byte
		X uint32
	}
	type hide struct{ r uint64 }
	type blankWide struct {
		A uint32
		_ hide // C: struct hide reserved, at byte 8 on every host
		B uint32
	}
	_ = hide{}.r
	type blankStruct struct {
		_ tail
		C uint8
	}
	_ = pad{}.pad // binary.Read cannot set this field

	le := binary.LittleEndian
	t.Run("padding only at the end", func(t *testing.T) {
		raw := le.AppendUint32(nil, 7)
		checkDecode(t, append(raw, 9, 0xff, 0xff, 0xff), tail{A: 7, B: 9})
	})
	t.Run("array of one element that ends in padding", func(t *testing.T) {
		checkDecode(t, le.AppendUint32(nil, 5), [1]tail{{A: 5}})
	})
	t.Run("array of elements with declared padding", func(t *testing.T) {
		raw := append(le.AppendUint32(nil, 1), 2, 0, 0, 0)
		raw = append(le.AppendUint32(raw, 3), 4, 0, 0, 0)
		checkDecode(t, raw, [2]blankTail{{A: 1, B: 2}, {A: 3, B: 4}})
	})
	t.Run("padding declared after a struct that ends in padding", func(t *testing.T) {
		type afterDeclared struct {
			T tail
			_ [3]byte
			C uint32
		}
		raw := append(le.AppendUint32(nil, 1), 2, 0xff, 0xff, 0xff)
		checkDecode(t, le.AppendUint32(raw, 3), afterDeclared{T: tail{A: 1, B: 2}, C: 3})
	})
	t.Run("padding declared after an array of one element that ends in padding", func(t *testing.T) {
		type afterArray struct {
			E [1]tail
			_ [3]byte
			C uint32
		}
		raw := append(le.AppendUint32(nil, 1), 2, 0, 0, 0)
		checkDecode(t, le.AppendUint32(raw, 3), afterArray{E: [1]tail{{A: 1, B: 2}}, C: 3})
	})
	t.Run("embedded struct, flattened as encoding/json sends it", func(t *testing.T) {
		// C: struct { __u32 a; __u8 b; __u8 c; }, c at byte 5
		type Tail tail
		type flat struct {
			Tail
			C uint8
		}
		raw := append(le.AppendUint32(nil, 1), 2, 3)
		checkDecode(t, raw, flat{Tail: Tail{A: 1, B: 2}, C: 3})
	})
	t.Run("embedded struct with its padding, flattened", func(t *testing.T) {
		// C: struct { __u8 x; __u8 a; __u32 b; }, b at byte 4
		type Hdr struct {
			A uint8
			_ [2]byte
			B uint32
		}
		type flat struct {
			X uint8
			Hdr
		}
		raw := append([]byte{1, 2, 0, 0}, le.AppendUint32(nil, 3)...)
		checkDecode(t, raw, flat{X: 1, Hdr: Hdr{A: 2, B: 3}})
	})
	t.Run("embedded struct of an unexported type, flattened", func(t *testing.T) {
		type flat struct {
			tail
			C uint8
		}
		raw := append(le.AppendUint32(nil, 1), 2, 3)
		checkDecode(t, raw, flat{tail: tail{A: 1, B: 2}, C: 3})
	})
	t.Run("embedded struct whose tag gives no name, flattened", func(t *testing.T) {
		type Tail tail
		type flat struct {
			Tail `json:",omitempty"`
			C    uint8
		}
		raw := append(le.AppendUint32(nil, 1), 2, 3)
		checkDecode(t, raw, flat{Tail: Tail{A: 1, B: 2}, C: 3})
	})
	t.Run("blank of a type with unexported fields", func(t *testing.T) {
		type hidden struct{ x uint32 }
		type withHidden struct {
			A uint32
			_ hidden
			B uint32
		}
		raw := le.AppendUint32(le.AppendUint32(nil, 1), 0xffffffff)
		checkDecode(t, le.AppendUint32(raw, 2), withHidden{A: 1, B: 2})
		_ = hidden{}.x
	})
	t.Run("embedded struct of an unexported type with a json name, nested", func(t *testing.T) {
		type word struct{ A uint32 }
		type named struct {
			word `json:"w"`
			C    uint32
		}
		checkDecode(t, le.AppendUint32(le.AppendUint32(nil, 1), 3), named{word: word{A: 1}, C: 3})
	})
	t.Run("fields with no data", func(t *testing.T) {
		type noCopy struct{}
		type empty struct {
			A      uint8
			X      [0]uint64 // C: aligned to 8, so the struct is 8 bytes
			noCopy noCopy
		}
		_ = empty{}.noCopy // a named unexported field with no data
		checkDecode(t, []byte{7}, empty{A: 7})
		if size := plugin.AuxSizeForTest[empty](); size != 8 {
			t.Errorf("C size = %d, want 8", size)
		}
	})
	t.Run("edges binary.Read does not read", func(t *testing.T) {
		type hidden struct{ x uint32 }
		type edges struct {
			A    uint8
			rsvd struct{ _ [3]byte } // unexported, but only blanks inside
			B    uint32
			Z    [0]hidden // nothing to read
			T    tail
			_    [0]uint8 // no data after the padding of T
		}
		_ = hidden{}.x
		_ = edges{}.rsvd
		raw := append([]byte{1, 0, 0, 0}, le.AppendUint32(nil, 2)...)
		raw = append(le.AppendUint32(raw, 3), 4)
		checkDecode(t, raw, edges{A: 1, B: 2, T: tail{A: 3, B: 4}})
	})
	t.Run("C size of a blank whose type ends in a reserved member", func(t *testing.T) {
		type N struct {
			A uint32
			B uint8
		}
		type legacy struct {
			N N
			_ [251]byte // C: __u8 r[251], at byte 8, after the 3 bytes of padding N ends in
		} // 260 bytes in C
		_ = legacy{}.N
		if size := plugin.AuxSizeForTest[struct{ _ legacy }](); size != 260 {
			t.Errorf("C size = %d, want 260", size)
		}
	})
	t.Run("embedded packed marker", func(t *testing.T) {
		type packed struct {
			plugin.Packed
			A uint8
			B uint32
		}
		checkDecode(t, append([]byte{1}, le.AppendUint32(nil, 2)...), packed{A: 1, B: 2})
	})
	t.Run("packed marker in an embedded struct", func(t *testing.T) {
		type PHdr struct {
			_ plugin.Packed
			A uint8
			B uint32
		}
		type outer struct {
			PHdr
			C uint32
		}
		raw := append([]byte{1}, le.AppendUint32(le.AppendUint32(nil, 2), 3)...)
		checkDecode(t, raw, outer{PHdr: PHdr{A: 1, B: 2}, C: 3})
	})
	t.Run("packed struct inside one that is not", func(t *testing.T) {
		raw := append([]byte{1, 2}, le.AppendUint32(nil, 3)...)
		checkDecode(t, append(raw, 4), inPacked{X: 1, P: packedPair{A: 2, B: 3}, Y: 4})
	})
	for _, tc := range []struct {
		name    string
		get     func(vinberov1connect.PluginServiceClient) error
		wantErr string
	}{
		{"padding inside a nested struct", getWith[nested],
			"aux type: field plugin_test.nested.In.B starts at byte 2 in C, but encoding/binary would read it from byte 1"},
		{"field after a struct that ends in padding", getWith[afterTail],
			"aux type: field plugin_test.afterTail.C starts at byte 8 in C, but encoding/binary would read it from byte 5"},
		{"elements that end in padding", getWith[[2]tail],
			"aux type: the elements of [2]plugin_test.tail (plugin_test.tail) end in 3 bytes of padding"},
		{"uint64 after uint32", getWith[wide],
			"aux type: field plugin_test.wide.B starts at byte 8 in C, but encoding/binary would read it from byte 4"},
		{"named unexported padding", getWith[pad],
			"aux type: field plugin_test.pad.pad is unexported"},
		{"int field", getWith[withInt],
			"aux type plugin_test.withInt is not fixed size"},
		{"slice", getWith[[]uint32], "aux type []uint32 is not fixed size"},
		{"blank member that C aligns", getWith[blankMember],
			"aux type: field plugin_test.blankMember._ starts at byte 4 in C, but encoding/binary would read it from byte 1"},
		{"blank longer than the padding a nested struct ends in", getWith[overFill],
			"aux type: field plugin_test.overFill._ follows 3 bytes of padding that T does not declare"},
		{"blank after a blank of a type that ends in a reserved member", getWith[afterLegacy],
			"aux type: field plugin_test.afterLegacy._ follows a _ field whose type has padding inside"},
		{"blank after a struct whose last member has padding inside", getWith[innerPadded],
			"aux type: field plugin_test.innerPadded._ follows a _ field whose type has padding inside"},
		{"blank after an array of blanks with padding", getWith[blankArray],
			"aux type: field plugin_test.blankArray._ follows a _ field whose type has padding inside"},
		{"blank aligned as its C member", getWith[blankWide],
			"aux type: field plugin_test.blankWide._ starts at byte 8 in C, but encoding/binary would read it from byte 4"},
		{"blank struct that ends in padding", getWith[blankStruct],
			"aux type: field plugin_test.blankStruct.C starts at byte 8 in C, but encoding/binary would read it from byte 5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A server that fails every call: the layout error must come first.
			srv := newFakeAuxServer()
			srv.err = errors.New("RPC made")
			err := tc.get(srv)
			if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Fatalf("Get error = %v, want one starting %q", err, tc.wantErr)
			}
		})
	}
}

// checkDecode has Get read raw, laid out as the C struct would be, into T.
func checkDecode[T comparable](t *testing.T, raw []byte, want T) {
	t.Helper()
	slot := make([]byte, bpf.SidAuxPluginRawMax)
	copy(slot, raw)
	srv := &rawGetServer{fakeAuxServer: newFakeAuxServer(), raw: slot}
	got, err := plugin.NewPluginAux[T](srv, "endpoint", 32).Get(context.Background(), 1)
	if err != nil || got != want {
		t.Errorf("Get = (%+v, %v), want %+v", got, err, want)
	}
}

func getWith[T any](client vinberov1connect.PluginServiceClient) error {
	_, err := plugin.NewPluginAux[T](client, "endpoint", 32).Get(context.Background(), 1)
	return err
}
