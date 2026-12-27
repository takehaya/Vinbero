package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

type publicationManager struct{ fakeCplane }

func (*fakeCplane) Publications(string) (string, map[string]string) { return "absent", nil }
func (*publicationManager) Publications(name string) (string, map[string]string) {
	if name == "silent" {
		return "pending", nil
	}
	values := make(map[string]string)
	for i := range 1024 {
		values[fmt.Sprintf("\xff%04d", i)] = strings.Repeat("\x00", 4096)
	}
	return "current", values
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
