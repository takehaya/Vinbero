package cli

import (
	"testing"

	"github.com/urfave/cli/v2"
)

// SetVersion is how the build stamps the CLI version into `vinbero --version`.
func TestSetVersion(t *testing.T) {
	saved := version
	defer func() { version = saved }()
	SetVersion("9.9.9")
	if got := NewApp().Version; got != "9.9.9" {
		t.Errorf("NewApp().Version = %q, want the version SetVersion set", got)
	}
}

// Every command reads the clients the Before hook stores in the app
// metadata. A context outside that hook cannot serve them, and the CLI must
// fail loudly rather than panic later with a nil dereference.
func TestClientsFromContextWithoutBeforeHookPanics(t *testing.T) {
	app := cli.NewApp()
	ctx := cli.NewContext(app, nil, nil)
	defer func() {
		if recover() == nil {
			t.Fatal("clientsFromContext returned without the Before hook")
		}
	}()
	clientsFromContext(ctx)
}
