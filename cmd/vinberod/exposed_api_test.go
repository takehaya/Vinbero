package main

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/config"
)

// A start warns when other hosts may reach the API, and not with the default
// configuration.
func TestWarnExposedAPI(t *testing.T) {
	cfg, err := config.Load("internal:\n  devices: [eth0]\n")
	if err != nil {
		t.Fatal(err)
	}
	for bind, want := range map[string]bool{
		cfg.InternalConfig.Server.BindAddress: false,
		"127.0.0.1:8080":                      false,
		"127.1.2.3:8080":                      false,
		"[::1]:8080":                          false,
		"[::ffff:127.0.0.1]:8080":             false,
		"localhost:8080":                      false,
		"0.0.0.0:8080":                        true,
		"[::]:8080":                           true,
		":8080":                               true,
		"192.0.2.1:8080":                      true,
		"[2001:db8::1]:8080":                  true,
		"[fe80::1%eth0]:8080":                 true,
		"node1.example:8080":                  true,
		"":                                    true, // net/http listens on :80
	} {
		core, logs := observer.New(zapcore.DebugLevel)
		warnExposedAPI(bind, zap.New(core))
		if got := logs.FilterLevelExact(zapcore.WarnLevel).Len() == 1; got != want {
			t.Errorf("bind %q: warned = %v, want %v", bind, got, want)
		}
	}
}
