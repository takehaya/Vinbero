package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestShutdownHandlerGracePeriod(t *testing.T) {
	for _, tc := range []struct {
		name               string
		work, wantTeardown time.Duration
	}{
		{"finishes after HTTP deadline", 11 * time.Second, 11 * time.Second},
		{"still running at timeout", 20 * time.Second, 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checkShutdownGracePeriod(t, tc.work, tc.wantTeardown)
			})
		})
	}
}

func checkShutdownGracePeriod(t *testing.T, work, wantTeardown time.Duration) {
	core, logs := observer.New(zap.WarnLevel)
	lg := zap.New(core)
	cfg := new(config.Config)
	pid := os.Getpid()
	addr := fmt.Sprintf("127.%d.%d.%d:18496", 64+pid>>16&63, pid>>8&255, pid&255)
	cfg.InternalConfig.Server.BindAddress = addr
	srv := server.NewServer(cfg, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, nil, lg)
	started, finished := make(chan struct{}), make(chan struct{})
	srv.Mux().HandleFunc("/block", func(http.ResponseWriter, *http.Request) {
		close(started)
		time.Sleep(work)
		close(finished)
	})
	if err := srv.StartAsync(); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(conn, "GET /block HTTP/1.1\r\nHost: vinbero\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	<-started
	// End network I/O so the test clock can advance while the
	// disconnected client's handler keeps working.
	_ = conn.Close()
	defer func() { <-finished }() // let the test clock advance past the last handler after teardown
	start := time.Now()
	defer func() {
		if got := time.Since(start); got != wantTeardown {
			t.Errorf("next defer ran after %v, want %v", got, wantTeardown)
		}
		warnings := logs.FilterLevelExact(zap.WarnLevel).All()
		select {
		case <-finished:
			if work > wantTeardown || len(warnings) != 0 {
				t.Errorf("handler finished before teardown with warnings %v", warnings)
			}
		default:
			if work <= wantTeardown || len(warnings) != 1 || warnings[0].ContextMap()["handlers"] != int64(1) {
				t.Errorf("handler still running at teardown with warnings %v", warnings)
			}
		}
	}()
	defer func() {
		if err := shutdown(srv, lg); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("shutdown = %v, want HTTP deadline exceeded", err)
		}
	}()
}
