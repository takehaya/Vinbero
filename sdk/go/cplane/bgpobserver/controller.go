// Package bgpobserver implements the shared read-only GoBGP route observer.
package bgpobserver

import (
	"fmt"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// Controller logs decoded routes and quarantines malformed BGP paths.
type Controller struct{ log func(cplane.LogLevel, string) }

// New requires full BGP input, without interpreting the opaque configuration.
func New(features uint64, log func(cplane.LogLevel, string)) (*Controller, error) {
	if features&cplane.FeatureBGPPath == 0 {
		return nil, fmt.Errorf("full BGP input is required")
	}
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	return &Controller{log: log}, nil
}

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	var results []cplane.EventResult
	for _, ev := range events {
		if ev.Kind != cplane.EventRoute {
			continue
		}
		if key, ok := keyOnlyWithdraw(ev.Route); ok {
			c.log(cplane.LogInfo, fmt.Sprintf("BGP family=%d/%d peer=%s path_id=%d withdraw=true route_key=%x",
				key.AFI, key.SAFI, key.Peer, key.PathID, key.Destination))
			continue
		}
		path, err := gobgppath.Decode(ev.Route)
		if err != nil {
			results = append(results, cplane.EventResult{
				Sequence: ev.Sequence, Disposition: cplane.Quarantine, Reason: err.Error(),
			})
			continue
		}
		c.log(cplane.LogInfo, fmt.Sprintf("BGP family=%d/%d peer=%s path_id=%d withdraw=%t nlri=%s attributes=%d",
			path.Key.AFI, path.Key.SAFI, path.Key.Peer, path.Key.PathID,
			path.Withdraw, path.NLRI.String(), len(path.Attributes)))
	}
	return results
}

// keyOnlyWithdraw returns the key of a withdrawal that names its path by
// key alone, as every withdrawal does for a plugin with an input policy: it
// is well formed, but gobgppath.Decode, which needs the NLRI, refuses it.
func keyOnlyWithdraw(r cplane.Route) (cplane.BGPPathKey, bool) {
	if !r.Withdraw || r.BGPPath == nil || len(r.BGPPath.NLRI) != 0 || r.BGPPath.EncodingError != "" {
		return cplane.BGPPathKey{}, false
	}
	return r.BGPKey()
}

func (*Controller) Tick(int64) {}
