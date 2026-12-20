package gobgppath

import (
	"fmt"
	"math"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// RDString renders a route distinguisher the way the host fills in Route.RD:
// the AS in decimal (70000:1), where bgp.RouteDistinguisherInterface.String
// prints a 4-octet AS dotted (1.4464:1). A 4-octet AS distinguisher whose AS
// fits 2 octets stays dotted (0.65000:1), because 65000:1 is another one.
func RDString(rd bgp.RouteDistinguisherInterface) string {
	if as4, ok := rd.(*bgp.RouteDistinguisherFourOctetAS); ok && as4.Admin > math.MaxUint16 {
		return fmt.Sprintf("%d:%d", as4.Admin, as4.Assigned)
	}
	return rd.String()
}
