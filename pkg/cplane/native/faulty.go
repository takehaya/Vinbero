//go:build faultinject

package native

import (
	"github.com/takehaya/vinbero/bench/rq1/plugins/faulty"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// Faulty is the fault-injection controller of bench/rq1/plugins/faulty. It
// is linked only into a daemon built with -tags faultinject, for measuring
// how a failing native controller affects the rest of the daemon.
const Faulty = faulty.ID

func init() {
	extensions[Faulty] = extension{write: true, build: func(config []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (controller, error) {
		c, err := faulty.New(config, grants, client, log)
		if err != nil {
			return nil, err
		}
		return c, nil
	}}
}
