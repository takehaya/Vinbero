package cli

import (
	"fmt"
	"strings"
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

// Commands that call the daemon read the clients the Before hook stores in the app
// metadata. A context outside that hook cannot serve them, and the CLI must
// fail there with a message that names the cause, not with a nil dereference
// or a failed type assertion.
func TestClientsFromContextWithoutBeforeHookPanics(t *testing.T) {
	app := cli.NewApp()
	app.Setup() // as Run does, so the metadata map exists but has no clients
	ctx := cli.NewContext(app, nil, nil)
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("clientsFromContext returned without the Before hook")
		}
		if msg := fmt.Sprint(r); !strings.Contains(msg, "Before hook missing") {
			t.Errorf("panic = %q, want one that names the missing Before hook", msg)
		}
	}()
	clientsFromContext(ctx)
}

func TestWarnEmptyCreate(t *testing.T) {
	for n, want := range []string{"Warning: create request without entries; nothing done\n", ""} {
		got, err := captureStderr(t, func() error {
			warnEmptyCreate(n)
			return nil
		})
		if err != nil || got != want {
			t.Errorf("entries=%d: stderr=%q, err=%v", n, got, err)
		}
	}
}
