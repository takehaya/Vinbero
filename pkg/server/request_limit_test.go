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

// gzipZeros is mib MiB of zero bytes and one more, compressed: a gzip stream
// may consist of several members, so one compressed MiB is repeated.
func gzipZeros(t *testing.T, mib int) []byte {
	t.Helper()
	member := func(n int) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	return append(bytes.Repeat(member(1<<20), mib), member(1)...)
}

// postGzip sends body, which is compressed, to the first method of svc and
// returns the answer.
func postGzip(t *testing.T, ts *httptest.Server, svc protoreflect.ServiceDescriptor, body []byte) string {
	t.Helper()
	return post(t, ts, svc, body, "gzip")
}

// post sends body with the content encoding given, none if empty, to the
// first method of svc and returns the answer.
func post(t *testing.T, ts *httptest.Server, svc protoreflect.ServiceDescriptor, body []byte, encoding string) string {
	t.Helper()
	url := ts.URL + "/" + string(svc.FullName()) + "/" + string(svc.Methods().Get(0).Name())
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/proto")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(msg)
}

// Every service refuses a request that is small on the wire and larger than
// the limit once decompressed. The services come from the API definition, so
// one mounted without a limit fails here.
func TestEveryServiceBoundsRequestSize(t *testing.T) {
	ts := newLimitTestServer(t, &config.Config{})
	over := gzipZeros(t, requestMaxBytes>>20)
	overPlugin := gzipZeros(t, pluginRequestMaxBytes(&config.Config{})>>20)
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
	for _, svc := range services {
		t.Run(string(svc.Name()), func(t *testing.T) {
			body := over
			if svc.FullName() == vinberov1connect.PluginServiceName {
				body = overPlugin
			}
			if msg := postGzip(t, ts, svc, body); !strings.Contains(msg, connect.CodeResourceExhausted.String()) {
				t.Errorf("answer = %s, want %v", msg, connect.CodeResourceExhausted)
			}
		})
	}
}

// A request within the limit is decoded: zeros are no valid message, which is
// what the answer then complains about. PluginService takes more than the
// others, and more than 64 MiB where max_module_bytes is raised.
func TestRequestsWithinTheLimitAreDecoded(t *testing.T) {
	raised := &config.Config{}
	raised.Setting.CplanePlugins.Limits.MaxModuleBytes = 40 << 20
	plugin := v1.File_vinbero_v1_plugin_proto.Services().ByName("PluginService")
	locator := v1.File_vinbero_v1_locator_proto.Services().ByName("LocatorService")
	for name, tc := range map[string]struct {
		svc protoreflect.ServiceDescriptor
		cfg *config.Config
		mib int // and one byte
	}{
		"default":             {plugin, &config.Config{}, requestMaxBytes >> 20},
		"another service":     {locator, &config.Config{}, requestMaxBytes>>20 - 1},
		"raised module limit": {plugin, raised, 64},
	} {
		t.Run(name, func(t *testing.T) {
			msg := postGzip(t, newLimitTestServer(t, tc.cfg), tc.svc, gzipZeros(t, tc.mib))
			if !strings.Contains(msg, connect.CodeInvalidArgument.String()) {
				t.Errorf("answer to %d MiB = %s, want %v", tc.mib, msg, connect.CodeInvalidArgument)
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
		{math.MaxInt/4 + 1, 1, math.MaxInt/2 + 3},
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

// Uncompressed, a request of 16 MiB is decoded and one byte more is refused.
func TestUncompressedRequestLimit(t *testing.T) {
	ts := newLimitTestServer(t, &config.Config{})
	locator := v1.File_vinbero_v1_locator_proto.Services().ByName("LocatorService")
	for _, tc := range []struct {
		size int
		want connect.Code
	}{
		{16 << 20, connect.CodeInvalidArgument},
		{16<<20 + 1, connect.CodeResourceExhausted},
	} {
		if msg := post(t, ts, locator, make([]byte, tc.size), ""); !strings.Contains(msg, tc.want.String()) {
			t.Errorf("answer to %d bytes = %s, want %v", tc.size, msg, tc.want)
		}
	}
}

// Compressed, a request is refused when it is over 16 MiB on the wire, also
// where it is less once decompressed.
func TestCompressedRequestLimitOnTheWire(t *testing.T) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 16<<20-100)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len() <= 16<<20 {
		t.Fatalf("%d bytes on the wire, want more than 16 MiB", buf.Len())
	}
	locator := v1.File_vinbero_v1_locator_proto.Services().ByName("LocatorService")
	if msg := postGzip(t, newLimitTestServer(t, &config.Config{}), locator, buf.Bytes()); !strings.Contains(msg, connect.CodeResourceExhausted.String()) {
		t.Errorf("answer = %s, want %v", msg, connect.CodeResourceExhausted)
	}
}
