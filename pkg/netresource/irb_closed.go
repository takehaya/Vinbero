package netresource

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
)

// CNIBridgeDropFilter is the name of the tc filter the vinbero CNI plugin
// puts on the ingress of the bridge of an L2 network, to drop all the bridge
// hands to the node's stack (pkg/cni inputDropName, which a test there keeps
// equal to this).
const CNIBridgeDropFilter = "vinbero_cni_drop"

// ErrIRBBridgeClosed: the bridge cannot be an IRB gateway, because its path
// to the node's stack is closed.
var ErrIRBBridgeClosed = errors.New("the bridge cannot carry an IRB gateway")

// checkIRBBridgeOpen refuses a bridge whose path to the node's stack is
// closed, which an IRB gateway needs: the IRB's addresses are the node's,
// and ARP, ND and the routed packets for them come in through the bridge.
// The vinbero CNI plugin closes that path on the bridge of an L2 network
// (the filter CNIBridgeDropFilter, IPv6 off, no ARP replies), and an
// operator may have turned IPv6 off on the bridge, where the kernel refuses
// an IPv6 address.
func checkIRBBridgeOpen(br netlink.Link, wantIPv6 bool) error {
	name := br.Attrs().Name
	filters, err := netlink.FilterList(br, netlink.HANDLE_MIN_INGRESS)
	// The kernel interrupts a dump that a change overlaps; ask again.
	for try := 0; try < 3 && errors.Is(err, netlink.ErrDumpInterrupted); try++ {
		filters, err = netlink.FilterList(br, netlink.HANDLE_MIN_INGRESS)
	}
	if err != nil {
		return fmt.Errorf("list the tc filters of bridge %s: %w", name, err)
	}
	for _, f := range filters {
		if b, ok := f.(*netlink.BpfFilter); ok && b.Name == CNIBridgeDropFilter {
			return fmt.Errorf("bridge %s is the bridge of a vinbero CNI L2 network (it has the tc filter %s, which drops all the bridge hands to the node's stack): %w; "+
				"the pods of an L2 network cannot be behind an IRB gateway; use another bridge domain for one of them",
				name, CNIBridgeDropFilter, ErrIRBBridgeClosed)
		}
	}
	if !wantIPv6 {
		return nil
	}
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6")
	// Without the file the host has no IPv6, and the address add says so.
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return fmt.Errorf("bridge %s has IPv6 disabled (net.ipv6.conf.%s.disable_ipv6=1), so it cannot take the anycast IPv6 address: %w; "+
			"set it to 0, or attach the IRB without an anycast IPv6 address",
			name, name, ErrIRBBridgeClosed)
	}
	return nil
}
