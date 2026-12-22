package main

import (
	"fmt"
	"os"

	vinberocli "github.com/takehaya/vinbero/pkg/cli"
	"github.com/takehaya/vinbero/pkg/completion"
)

// goreleaser injects these via the default ldflags
// (-X main.version / main.commit / main.date / main.builtBy). They mirror the
// vinberod daemon so `vinbero --version` reports the real release version
// instead of "dev".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
	builtBy = "unknown"
)

func main() {
	vinberocli.SetVersion(fmt.Sprintf("%s, %s, %s, %s", version, commit, date, builtBy))
	if err := completion.Run(vinberocli.NewApp()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
