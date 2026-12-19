package netlinksub

import (
	"fmt"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ListTableRoutes lists the routes of one routing table, of family
// (unix.AF_UNSPEC for every family), in the calling thread's network
// namespace.
//
// The request goes out on a socket with strict checking
// (NETLINK_GET_STRICT_CHK), under which the kernel reads the table in the
// request and sends that table's routes only. Without it the kernel ignores
// the table and sends every route of every table, and the library drops the
// others. A kernel that refuses the option gets the same request without it,
// and the result is the same either way.
//
// Under strict checking, a dump of one family (not AF_UNSPEC) of a table
// the kernel does not have fails with ENOENT instead of returning nothing.
func ListTableRoutes(family int, table uint32) ([]netlink.Route, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a route socket: %w", err)
	}
	defer h.Close()
	_ = h.SetStrictCheck(true) // refused: the request is sent as without it
	return h.RouteListFiltered(family, &netlink.Route{Table: int(table)}, netlink.RT_FILTER_TABLE)
}
