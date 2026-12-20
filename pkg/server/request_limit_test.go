package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func newLimitTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	s := NewServer(&config.Config{}, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
	s.Setup()
	ts := httptest.NewServer(s.Mux())
	t.Cleanup(ts.Close)
	return ts
}

// gzipZeros is n zero bytes, compressed.
func gzipZeros(t *testing.T, n int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := io.CopyN(w, zeros{}, n); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// Every service refuses a request that is small on the wire and larger than
// the limit once decompressed. The services come from the API definition, so
// one mounted without a limit fails here.
func TestEveryServiceBoundsRequestSize(t *testing.T) {
	ts := newLimitTestServer(t)
	over := gzipZeros(t, requestMaxBytes+1)
	overPlugin := gzipZeros(t, int64(pluginRequestMaxBytes(&config.Config{}))+1)
	services := 0
	protoregistry.GlobalFiles.RangeFilesByPackage("vinbero.v1", func(fd protoreflect.FileDescriptor) bool {
		for i := range fd.Services().Len() {
			services++
			svc := fd.Services().Get(i)
			body := over
			if svc.FullName() == vinberov1connect.PluginServiceName {
				body = overPlugin
			}
			path := "/" + string(svc.FullName()) + "/" + string(svc.Methods().Get(0).Name())
			req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/proto")
			req.Header.Set("Content-Encoding", "gzip")
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			msg, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if !strings.Contains(string(msg), connect.CodeResourceExhausted.String()) {
				t.Errorf("%s: %d %s, want %v", path, resp.StatusCode, msg, connect.CodeResourceExhausted)
			}
		}
		return true
	})
	if services == 0 {
		t.Fatal("no service found in the API definition")
	}
}

// A plugin larger than the limit of the other services reaches the handler,
// which refuses this one for what it holds.
func TestPluginServiceTakesLargePrograms(t *testing.T) {
	ts := newLimitTestServer(t)
	client := vinberov1connect.NewPluginServiceClient(ts.Client(), ts.URL)
	_, err := client.PluginRegister(context.Background(), connect.NewRequest(&v1.PluginRegisterRequest{
		MapType: "endpoint", Index: 32, Program: "p", BpfElf: make([]byte, 2*requestMaxBytes),
	}))
	if got := connect.CodeOf(err); err == nil || got == connect.CodeResourceExhausted {
		t.Errorf("a %d byte program = %v, want the handler's own error", 2*requestMaxBytes, err)
	}
}

// The plugin limit follows a raised max_module_bytes, so a module the config
// admits still fits in a request.
func TestPluginRequestLimitFollowsModuleLimit(t *testing.T) {
	for module, want := range map[int]int{
		0:           64 << 20,
		32 << 20:    64 << 20,
		100 << 20:   116 << 20,
		math.MaxInt: math.MaxInt,
	} {
		cfg := &config.Config{}
		cfg.Setting.CplanePlugins.Limits.MaxModuleBytes = module
		if got := pluginRequestMaxBytes(cfg); got != want {
			t.Errorf("max_module_bytes %d: limit = %d, want %d", module, got, want)
		}
	}
}
