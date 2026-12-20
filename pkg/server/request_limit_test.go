package server

import (
	"bytes"
	"compress/gzip"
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

func newLimitTestServer(t *testing.T, cfg *config.Config) *httptest.Server {
	t.Helper()
	s := NewServer(cfg, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
	s.Setup()
	ts := httptest.NewServer(s.Mux())
	t.Cleanup(ts.Close)
	return ts
}

// gzipZeros is n zero bytes, compressed.
func gzipZeros(t *testing.T, n int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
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
	ts := newLimitTestServer(t, &config.Config{})
	over := gzipZeros(t, requestMaxBytes+1)
	overPlugin := gzipZeros(t, int64(pluginRequestMaxBytes(&config.Config{}))+1)
	var services []protoreflect.ServiceDescriptor
	protoregistry.GlobalFiles.RangeFilesByPackage("vinbero.v1", func(fd protoreflect.FileDescriptor) bool {
		for i := range fd.Services().Len() {
			services = append(services, fd.Services().Get(i))
		}
		return true
	})
	if len(services) == 0 {
		t.Fatal("no service found in the API definition")
	}
	// The server holds each request in memory: not all at once.
	slots := make(chan struct{}, 4)
	for _, svc := range services {
		t.Run(string(svc.Name()), func(t *testing.T) {
			t.Parallel()
			slots <- struct{}{}
			defer func() { <-slots }()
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
			defer func() { _ = resp.Body.Close() }()
			msg, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(msg), connect.CodeResourceExhausted.String()) {
				t.Errorf("%s: %d %s, want %v", path, resp.StatusCode, msg, connect.CodeResourceExhausted)
			}
		})
	}
}

// A program larger than the limit of the other services reaches the handler,
// which refuses this one because it is no ELF; so does one over 64 MiB where
// the config admits modules of that size.
func TestPluginServiceTakesLargePrograms(t *testing.T) {
	raised := &config.Config{}
	raised.Setting.CplanePlugins.Limits.MaxModuleBytes = 40 << 20
	for name, tc := range map[string]struct {
		cfg  *config.Config
		size int
	}{
		"default":             {&config.Config{}, 2 * requestMaxBytes},
		"raised module limit": {raised, 65 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			ts := newLimitTestServer(t, tc.cfg)
			client := vinberov1connect.NewPluginServiceClient(ts.Client(), ts.URL)
			_, err := client.PluginRegister(t.Context(), connect.NewRequest(&v1.PluginRegisterRequest{
				MapType: "endpoint", Index: 32, Program: "p", BpfElf: make([]byte, tc.size),
			}))
			if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "parse BPF ELF") {
				t.Errorf("a %d byte program = %v, want the handler's ELF error", tc.size, err)
			}
		})
	}
}

// The plugin limit follows raised module and configuration limits, with room
// for both in base64, so what the config admits fits in a JSON request.
func TestPluginRequestLimitFollowsConfig(t *testing.T) {
	for _, tc := range []struct{ module, blob, want int }{
		{0, 0, 64 << 20},
		{16 << 20, 4 << 20, 64 << 20},
		{48 << 20, 0, 104 << 20}, // the default buffer is 4 MiB
		{0, 32 << 20, 96 << 20},  // the default module is 16 MiB
		{48 << 20, 16 << 20, 128 << 20},
		{math.MaxInt, 0, math.MaxInt},
		{1, math.MaxInt, math.MaxInt},
		{-1, -1, 64 << 20},
	} {
		cfg := &config.Config{}
		cfg.Setting.CplanePlugins.Limits.MaxModuleBytes = tc.module
		cfg.Setting.CplanePlugins.Limits.MaxBufferBytes = tc.blob
		if got := pluginRequestMaxBytes(cfg); got != tc.want {
			t.Errorf("module %d, buffer %d: limit = %d, want %d", tc.module, tc.blob, got, tc.want)
		}
	}
}
