package config

import "testing"

// The API listens on loopback unless the file says otherwise, and an explicit
// address is taken as written.
func TestServerBindDefault(t *testing.T) {
	for yaml, want := range map[string]string{
		"internal:\n  devices: [eth0]\n":                           "127.0.0.1:8080",
		"internal:\n  server: {}\n":                                "127.0.0.1:8080",
		"internal:\n  server:\n    bind: \"0.0.0.0:8080\"\n":       "0.0.0.0:8080",
		"internal:\n  server:\n    bind: \"[2001:db8::1]:9000\"\n": "[2001:db8::1]:9000",
	} {
		cfg, err := Load(yaml)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.InternalConfig.Server.BindAddress; got != want {
			t.Errorf("bind of %q = %q, want %q", yaml, got, want)
		}
	}
}
