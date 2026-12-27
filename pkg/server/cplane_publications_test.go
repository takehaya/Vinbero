package server

import (
	"context"
	"fmt"
	"iter"
	stdmaps "maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/cplane"
)

type publicationManager struct{ fakeCplane }

func (*publicationManager) Stats() []cplane.PluginStats {
	limit := int64(1<<32 + 1)
	return []cplane.PluginStats{{Name: "source", Quotas: cplane.Quotas{MaxPublications: int(limit)}}}
}

func TestPublishStatsQuota(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("requires a quota wider than 32 bits")
	}
	s := &PluginServer{cplane: &publicationManager{}}
	res, err := s.CplanePluginStats(t.Context(), connect.NewRequest(&v1.CplanePluginStatsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if got := int64(res.Msg.Plugins[0].MaxPublications); got != 1<<32+1 {
		t.Fatalf("publication quota narrowed to %d", got)
	}
}

func (*fakeCplane) Publications(string) (string, iter.Seq2[string, string]) {
	return "absent", stdmaps.All(map[string]string(nil))
}
func (*publicationManager) Publications(name string) (string, iter.Seq2[string, string]) {
	if name == "silent" {
		return "pending", stdmaps.All(map[string]string(nil))
	}
	return "current", func(yield func(string, string) bool) {
		value := strings.Repeat("\x00", 4096)
		for i := range 1024 {
			if !yield(fmt.Sprintf("\xff%04d", i), value) {
				return
			}
		}
	}
}

func TestPublishStream(t *testing.T) {
	_, h := vinberov1connect.NewPluginServiceHandler(&PluginServer{cplane: &publicationManager{}})
	srv := httptest.NewServer(h)
	defer srv.Close()
	client := vinberov1connect.NewPluginServiceClient(srv.Client(), srv.URL, connect.WithReadMaxBytes(1<<20))
	for _, name := range []string{"source", "silent"} {
		stream, err := client.CplanePluginPublications(t.Context(), connect.NewRequest(&v1.CplanePluginPublicationsRequest{Name: name}))
		if err != nil {
			t.Fatal(err)
		}
		n, pages := 0, 0
		for stream.Receive() {
			pages++
			msg := stream.Msg()
			if name == "silent" && msg.State != "pending" || name == "source" && msg.State != "current" {
				t.Fatal(msg.State)
			}
			for _, pair := range msg.Publications {
				if string(pair.Key) != fmt.Sprintf("\xff%04d", n) || len(pair.Value) != 4096 {
					t.Fatalf("bad row %d", n)
				}
				n++
			}
		}
		if err := stream.Err(); err != nil {
			t.Fatal(err)
		}
		if name == "silent" && (pages != 1 || n != 0) || name == "source" && (pages < 2 || n != 1024) {
			t.Fatalf("%s: %d pages, %d rows", name, pages, n)
		}
	}
}

type gatedPublications struct {
	publicationManager
	entered, release chan struct{}
}

func (g *gatedPublications) Publications(name string) (string, iter.Seq2[string, string]) {
	if name == "hold" {
		g.entered <- struct{}{}
		<-g.release
	}
	return "pending", stdmaps.All(map[string]string(nil))
}

func TestPublishStreamLimit(t *testing.T) {
	g := &gatedPublications{entered: make(chan struct{}, 8), release: make(chan struct{})}
	_, h := vinberov1connect.NewPluginServiceHandler(&PluginServer{cplane: g})
	srv := httptest.NewServer(h)
	defer srv.Close()
	client := vinberov1connect.NewPluginServiceClient(srv.Client(), srv.URL)
	read := func(name string) error {
		stream, err := client.CplanePluginPublications(t.Context(), connect.NewRequest(&v1.CplanePluginPublicationsRequest{Name: name}))
		if err != nil {
			return err
		}
		defer stream.Close()
		for stream.Receive() {
		}
		return stream.Err()
	}
	done := make(chan error, 8)
	func() {
		defer close(g.release)
		for range 8 {
			go func() { done <- read("hold") }()
		}
		for range 8 {
			select {
			case <-g.entered:
			case err := <-done:
				t.Fatalf("early return: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("missing stream")
			}
		}
		if err := read("extra"); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Fatalf("ninth stream: %v", err)
		}
	}()
	for range 8 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err := read("again"); err != nil {
		t.Fatal(err)
	}
}

// Scale only the publication deadline, leaving HTTP flow control in place.
type shortWriteDeadline struct {
	http.ResponseWriter
	http.Flusher
	t *testing.T
}

func (w shortWriteDeadline) SetWriteDeadline(d time.Time) error {
	if left := time.Until(d); left < 59*time.Second || left > time.Minute {
		w.t.Errorf("write deadline in %s", left)
	}
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
}

func TestPublishSlowCollector(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2c=%t", h2), func(t *testing.T) {
			s := &Server{mux: http.NewServeMux()}
			s.mux.Handle(vinberov1connect.NewPluginServiceHandler(&PluginServer{cplane: &publicationManager{}}))
			finished := make(chan struct{})
			addr := startShortTimeouts(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(finished)
				if (r.ProtoMajor == 2) != h2 {
					t.Errorf("protocol %s", r.Proto)
				}
				s.serveRequest(shortWriteDeadline{w, w.(http.Flusher), t}, r)
			}))
			var protocols http.Protocols
			protocols.SetHTTP1(!h2)
			protocols.SetUnencryptedHTTP2(h2)
			var dial net.Dialer
			tr := &http.Transport{Protocols: &protocols, HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: 1 << 20}, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
				c, err := dial.DialContext(ctx, n, a)
				if err == nil {
					err = c.(*net.TCPConn).SetReadBuffer(32768)
				}
				return c, err
			}}
			defer tr.CloseIdleConnections()
			client := vinberov1connect.NewPluginServiceClient(&http.Client{Transport: tr, Timeout: 10 * time.Second}, "http://"+addr, connect.WithAcceptCompression("gzip", nil, nil))
			stream, err := client.CplanePluginPublications(t.Context(), connect.NewRequest(&v1.CplanePluginPublicationsRequest{Name: "source"}))
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if !stream.Receive() {
				t.Fatal(stream.Err())
			}
			select {
			case <-finished:
				t.Fatal("collector did not stall")
			case <-time.After(50 * time.Millisecond):
			}
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
				t.Fatal("collector retained snapshot")
			}
		})
	}
}
