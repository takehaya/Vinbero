package gobgp

import (
	"context"
	"net"
	"strings"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"golang.org/x/sys/unix"
)

const (
	unnumberedAddMaxWait = 2 * time.Second
	noLinkLocalNeighMsg  = "no ipv6 link-local neighbor found"
)

var unnumberedAddBackoffs = [...]time.Duration{
	10 * time.Millisecond,
	20 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
}

// primeIPv6ND sends a best-effort ICMPv6 Echo Request (type=128, code=0) to
// the all-nodes link-local multicast address ff02::1 on ifname. On a fresh
// point-to-point link (such as a newly created veth pair) the peer's reply
// populates the kernel's IPv6 neighbor cache so GoBGP's
// GetIPv6LinkLocalNeighborAddress can discover the link-local neighbor.
// Permission errors (e.g. missing CAP_NET_RAW) are ignored.
func primeIPv6ND(ifname string) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(fd) }()
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifi.Index)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 1)

	// ICMPv6 Echo Request: type=128, code=0, checksum=0 (filled by kernel), id=0, seq=1.
	pkt := [8]byte{128, 0, 0, 0, 0, 0, 0, 1}
	dst := &unix.SockaddrInet6{
		Addr:   [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		ZoneId: uint32(ifi.Index),
	}
	_ = unix.Sendto(fd, pkt[:], 0, dst)
}

func isNoLinkLocalNeighborErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), noLinkLocalNeighMsg)
}

func addUnnumberedPeerWithPrime(ctx context.Context, srv *gobgpsrv.BgpServer, peer *gobgpapi.Peer, ifname string) error {
	deadline := time.Now().Add(unnumberedAddMaxWait)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	for attempt := 0; ; attempt++ {
		primeIPv6ND(ifname)
		err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer})
		if err == nil || !isNoLinkLocalNeighborErr(err) {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return err
		}
		wait := unnumberedAddBackoffs[min(attempt, len(unnumberedAddBackoffs)-1)]
		if wait > remaining {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// resolveLivePeer finds a live GoBGP peer by either its unnumbered interface
// name (Conf.NeighborInterface) or its canonical IP address
// (Conf.NeighborAddress / State.NeighborAddress), and returns the peer along
// with its non-empty resolved neighbor address suitable for GoBGP API requests
// (notably DeletePeer, which panics on empty Address and fails on down links
// if Interface is populated).
func (s *Session) resolveLivePeer(ctx context.Context, srv *gobgpsrv.BgpServer, key string, enableAdvertised bool) (*gobgpapi.Peer, string, error) {
	raw := strings.TrimSpace(key)
	canon := canonicalPeerAddr(raw)
	var found *gobgpapi.Peer
	err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{
		EnableAdvertised: enableAdvertised,
	}, func(p *gobgpapi.Peer) {
		if found != nil {
			return
		}
		if peerMatchesKey(p, raw, canon) {
			found = p
		}
	})
	if err != nil {
		return nil, "", err
	}
	if found == nil {
		return nil, "", nil
	}
	resolved := resolvedAPIPeerAddr(found)
	return found, resolved, nil
}

func peerMatchesKey(p *gobgpapi.Peer, raw, canon string) bool {
	if c := p.GetConf(); c != nil {
		if iface := c.GetNeighborInterface(); iface != "" && iface == raw {
			return true
		}
		if addr := c.GetNeighborAddress(); addr != "" && canonicalPeerAddr(addr) == canon {
			return true
		}
	}
	if st := p.GetState(); st != nil {
		if addr := st.GetNeighborAddress(); addr != "" && canonicalPeerAddr(addr) == canon {
			return true
		}
	}
	return false
}

func resolvedAPIPeerAddr(p *gobgpapi.Peer) string {
	if st := p.GetState(); st != nil && st.GetNeighborAddress() != "" {
		return st.GetNeighborAddress()
	}
	if c := p.GetConf(); c != nil && c.GetNeighborAddress() != "" {
		return c.GetNeighborAddress()
	}
	return ""
}
