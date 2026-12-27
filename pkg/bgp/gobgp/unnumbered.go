package gobgp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpoc "github.com/osrg/gobgp/v4/pkg/config/oc"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
)

const (
	unnumberedAddMaxWait           = 500 * time.Millisecond
	defaultUnnumberedRetryInterval = 500 * time.Millisecond
	maxUnnumberedRetryBackoff      = 30 * time.Second
	unnumberedPrimeSettleDelay     = 25 * time.Millisecond
	noLinkLocalNeighMsg            = "no ipv6 link-local neighbor found"
	noLinkLocalAddrMsg             = "no ipv6 link local address"
	noSuchInterfaceMsg             = "no such network interface"
	multipleLinkLocalNeighMsg      = "link-local neighbors. only support p2p link"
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

func isUnnumberedPendingErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, noLinkLocalNeighMsg) ||
		strings.Contains(msg, noLinkLocalAddrMsg) ||
		strings.Contains(msg, noSuchInterfaceMsg)
}

// isUnnumberedNeighborAmbiguousErr reports GoBGP's answer for an interface
// whose neighbour table holds more than one IPv6 link-local entry that is not
// FAILED ("found 2 link-local neighbors. only support p2p link"). Like the
// answers isUnnumberedPendingErr matches, it comes from the kernel's neighbour
// table at the moment of the lookup, not from the configuration: on a
// point-to-point link a STALE entry of a peer replaced while vinberod was
// stopped, or a peer with two link-local addresses, gives it, and it goes away
// when the extra entry does. PeerAdd still refuses such a peer (AddPeer); a
// peer restored at start is queued as pending instead (AddBootPeer).
func isUnnumberedNeighborAmbiguousErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), multipleLinkLocalNeighMsg)
}

func isInterfaceUp(ifname string) bool {
	ifi, err := net.InterfaceByName(ifname)
	return err == nil && ifi.Flags&net.FlagUp != 0
}

func hasLocalLinkLocalIPv6(ifname string) bool {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if ipNet.IP.To4() == nil && ipNet.IP.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// unnumberedLinkLookupErr reports why GoBGP's SetDefaultNeighborConfigValues
// cannot currently resolve the IPv6 link-local peer and local address for
// ifname, or nil if it can. It returns only link-down / unresolved-neighbor
// conditions that should demote the peer to pending; for other errors (such
// as multiple neighbors on a non-p2p link) it returns nil so GoBGP surfaces
// them.
func unnumberedLinkLookupErr(ifname string) error {
	if !isInterfaceUp(ifname) || !hasLocalLinkLocalIPv6(ifname) {
		return errUnnumberedLinkUnavailable
	}
	if _, err := gobgpoc.GetIPv6LinkLocalNeighborAddress(ifname); isUnnumberedPendingErr(err) {
		return err
	}
	return nil
}

// unnumberedSessionHoldsLink reports whether a live unnumbered peer stays in
// the speaker although the lookup of its neighbor failed: its session is
// Established and its interface is up, has carrier and has a link-local
// address, so only the neighbour entry is missing (flushed by hand, or dropped
// by a carrier flap shorter than the hold time), and the next packet to the
// peer brings it back. Demoting such a peer would reset a working session for
// an edit; the edit fails instead and can be sent again. A peer on a link that
// is down or has lost its carrier is still demoted, so that the dead link does
// not block peer and peer-group updates.
func unnumberedSessionHoldsLink(live *gobgpapi.Peer, iface string) bool {
	if live.GetState().GetSessionState() != gobgpapi.PeerState_SESSION_STATE_ESTABLISHED {
		return false
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil || ifi.Flags&(net.FlagUp|net.FlagRunning) != net.FlagUp|net.FlagRunning {
		return false
	}
	return hasLocalLinkLocalIPv6(iface)
}

// errUnnumberedMemberHeld marks the refusal of a peer-group update because a
// member is held (unnumberedSessionHoldsLink).
var errUnnumberedMemberHeld = errors.New("established unnumbered member's neighbor cannot be looked up")

var errUnnumberedLinkUnavailable = errors.New("unnumbered interface link or link-local neighbor unavailable")

// demoteLiveUnnumberedLocked removes a live unnumbered peer from GoBGP by its
// resolved address and moves it back into pendingUnnumbered so it does not
// block UpdatePeer / UpdatePeerGroup while its link is down and automatically
// rejoins once the link returns. Callers hold adminMu (and NOT dynMu).
func (s *Session) demoteLiveUnnumberedLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	iface, resolved string,
	p bgp.PeerConfig,
	cause error,
) error {
	if _, perr := netip.ParseAddr(resolved); perr == nil {
		if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{
			Address:   resolved,
			Interface: "",
		}); err != nil && !strings.Contains(err.Error(), "can't delete a peer configuration") {
			return fmt.Errorf("demote unnumbered peer %s: %w", iface, err)
		}
	}
	canonResolved := canonicalPeerAddr(resolved)
	cp := clonePeerConfig(p)
	s.dynMu.Lock()
	delete(s.unnumberedAddrs, iface)
	if canonResolved != "" {
		delete(s.staticPeers, canonResolved)
	}
	s.setPendingUnnumberedLocked(iface, cp, cause)
	if strings.TrimSpace(cp.PeerGroup) != "" {
		s.peerGroupMembers[iface] = clonePeerConfig(cp)
	} else {
		delete(s.peerGroupMembers, iface)
	}
	s.dynMu.Unlock()
	s.notePeer(canonResolved)
	s.setPeerDescription(iface, cp.Description)
	s.wakePendingUnnumbered()
	s.logger.Warn("BGP live unnumbered peer link unavailable; demoted to pending for retry",
		zap.String("neighbor_interface", iface),
		zap.String("peer_group", cp.PeerGroup),
		zap.Error(cause),
	)
	return nil
}

func addUnnumberedPeerWithPrime(ctx context.Context, srv *gobgpsrv.BgpServer, peer *gobgpapi.Peer, ifname string) error {
	if !isInterfaceUp(ifname) {
		return srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer})
	}
	deadline := time.Now().Add(unnumberedAddMaxWait)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	for attempt := 0; ; attempt++ {
		primeIPv6ND(ifname)
		err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer})
		if err == nil || !isUnnumberedPendingErr(err) {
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

// pendingRetry is what the pending worker keeps for one pending unnumbered
// peer: why it could not be added the last time, shown in its status, and
// when to try it again.
type pendingRetry struct {
	reason string
	// failures counts the tries in a row that failed with an error that
	// stays (isUnnumberedPendingErr is false: two neighbors on the link, an
	// MD5 secret that cannot be read, a TCP-AO keychain or send_id that
	// GoBGP does not have). Each doubles the wait.
	failures int
	// next is the earliest time of the next try; zero means the next tick.
	next time.Time
}

// setPendingUnnumberedLocked queues p as pending with cause as its reason
// and the next try at the next tick. Callers hold dynMu.
func (s *Session) setPendingUnnumberedLocked(iface string, p bgp.PeerConfig, cause error) {
	s.pendingUnnumbered[iface] = clonePeerConfig(p)
	r := pendingRetry{}
	if cause != nil {
		r.reason = cause.Error()
	}
	s.pendingRetries[iface] = r
}

// retryPendingNowLocked moves the next try of a pending peer to the next
// tick, keeping its reason: its configuration changed, or an operator asked
// for a reset. Callers hold dynMu.
func (s *Session) retryPendingNowLocked(iface string) {
	r, ok := s.pendingRetries[iface]
	if !ok {
		return
	}
	r.failures = 0
	r.next = time.Time{}
	s.pendingRetries[iface] = r
}

// retryPendingGroupMembersNowLocked moves the next try of every pending
// member of group to the next tick, after a change of the group. It walks
// the pending peers, as collectPeerGroupMembersLocked does. Callers hold
// dynMu.
func (s *Session) retryPendingGroupMembersNowLocked(group string) bool {
	found := false
	for iface, p := range s.pendingUnnumbered {
		if p.PeerGroup == group {
			s.retryPendingNowLocked(iface)
			found = true
		}
	}
	return found
}

// pendingRetryDue reports whether a pending peer may be tried at now.
func (s *Session) pendingRetryDue(iface string, now time.Time) bool {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	return !now.Before(s.pendingRetries[iface].next)
}

// notePendingFailure records why a try of a pending peer failed and when to
// try it again: at the next tick for a link that is not ready yet, after a
// wait that doubles up to maxUnnumberedRetryBackoff for an error that stays.
// lasting tells the two apart. It returns whether the reason changed, so that
// the caller logs each reason once, and the wait.
func (s *Session) notePendingFailure(iface string, cause error, lasting bool, interval time.Duration, now time.Time) (bool, time.Duration) {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	r, ok := s.pendingRetries[iface]
	if _, pending := s.pendingUnnumbered[iface]; !pending {
		return false, 0
	}
	reason := cause.Error()
	changed := !ok || r.reason != reason
	r.reason = reason
	var wait time.Duration
	if !lasting {
		r.failures = 0
	} else {
		r.failures++
		wait = min(interval<<min(r.failures, 16), maxUnnumberedRetryBackoff)
	}
	r.next = time.Time{}
	if wait > 0 {
		r.next = now.Add(wait)
	}
	s.pendingRetries[iface] = r
	return changed, wait
}

func (s *Session) pendingReason(iface string) string {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	return s.pendingRetries[iface].reason
}

func (s *Session) wakePendingUnnumbered() {
	s.watchMu.Lock()
	ch := s.pendingWake
	s.watchMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Session) pendingUnnumberedSnapshot() []bgp.PeerConfig {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	if len(s.pendingUnnumbered) == 0 {
		return nil
	}
	out := make([]bgp.PeerConfig, 0, len(s.pendingUnnumbered))
	for _, p := range s.pendingUnnumbered {
		out = append(out, clonePeerConfig(p))
	}
	return out
}

func (s *Session) runPendingUnnumberedWorker(ctx context.Context, srv *gobgpsrv.BgpServer, wake <-chan struct{}) {
	interval := s.unnumberedRetryInterval
	if interval <= 0 {
		interval = defaultUnnumberedRetryInterval
	}
	var ticker *time.Ticker
	stopTicker := func() {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
		}
	}
	defer stopTicker()

	for {
		pending := s.pendingUnnumberedSnapshot()
		if len(pending) == 0 {
			stopTicker()
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}
		if ticker == nil {
			ticker = time.NewTicker(interval)
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-ticker.C:
		}
		s.reconcilePendingUnnumbered(ctx, srv, interval)
	}
}

func (s *Session) reconcilePendingUnnumbered(ctx context.Context, srv *gobgpsrv.BgpServer, interval time.Duration) {
	pending := s.pendingUnnumberedSnapshot()
	for _, p := range pending {
		if ctx.Err() != nil {
			return
		}
		if !s.pendingRetryDue(p.NeighborInterface, time.Now()) {
			continue
		}
		if !isInterfaceUp(p.NeighborInterface) {
			s.logPendingFailure(p.NeighborInterface,
				fmt.Errorf("interface %s is down or missing", p.NeighborInterface), false, interval)
			continue
		}
		primeIPv6ND(p.NeighborInterface)
		timer := time.NewTimer(unnumberedPrimeSettleDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		s.tryPromotePendingUnnumbered(ctx, srv, p.NeighborInterface, interval)
	}
}

// logPendingFailure records a failed try of a pending peer and logs an error
// that stays when it is not the reason recorded last. A link that is not
// ready yet is only recorded: queueing or demoting the peer logged it, and a
// link that flaps would log it on every change.
func (s *Session) logPendingFailure(ifname string, cause error, lasting bool, interval time.Duration) {
	changed, wait := s.notePendingFailure(ifname, cause, lasting, interval, time.Now())
	if !changed || !lasting {
		return
	}
	s.logger.Warn("pending unnumbered BGP peer not added; retrying",
		zap.String("neighbor_interface", ifname),
		zap.Duration("retry_after", max(wait, interval)),
		zap.Error(cause))
}

func (s *Session) tryPromotePendingUnnumbered(ctx context.Context, srv *gobgpsrv.BgpServer, ifname string, interval time.Duration) {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if s.bgpServer() != srv {
		return
	}
	s.dynMu.Lock()
	p, ok := s.pendingUnnumbered[ifname]
	var pgPtr *bgp.PeerGroupConfig
	if ok && p.PeerGroup != "" {
		if pg, pgOK := s.peerGroups[p.PeerGroup]; pgOK {
			pgCopy := pg.Clone()
			pgPtr = &pgCopy
		}
	}
	s.dynMu.Unlock()
	if !ok {
		return
	}
	addCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := withAPIPeer(p, pgPtr, func(peer *gobgpapi.Peer) error {
		return srv.AddPeer(addCtx, &gobgpapi.AddPeerRequest{Peer: peer})
	})
	if err != nil {
		s.logPendingFailure(ifname, err, !isUnnumberedPendingErr(err), interval)
		return
	}
	resolved := ifname
	if _, r, lerr := s.resolveLivePeer(addCtx, srv, ifname, false); lerr == nil && r != "" {
		resolved = canonicalPeerAddr(r)
	}
	s.dynMu.Lock()
	delete(s.pendingUnnumbered, ifname)
	delete(s.pendingRetries, ifname)
	s.unnumberedAddrs[ifname] = resolved
	if resolved != "" {
		s.staticPeers[resolved] = struct{}{}
	}
	if strings.TrimSpace(p.PeerGroup) != "" {
		s.peerGroupMembers[ifname] = clonePeerConfig(p)
	}
	s.dynMu.Unlock()
	if perr := s.reconcilePeerPolicyOverrides(addCtx, srv, pgPtr, resolved); perr != nil {
		s.logger.Warn("pending unnumbered BGP peer policy reconcile failed",
			zap.String("neighbor_interface", ifname), zap.Error(perr))
	}
	if p.AdminDown {
		if aerr := s.waitPeerAdminState(addCtx, srv, resolved, true); aerr != nil {
			s.logger.Warn("pending unnumbered BGP peer admin_down wait failed",
				zap.String("neighbor_interface", ifname), zap.Error(aerr))
		}
		s.notePeer(resolved)
	}
	s.setPeerDescription(ifname, p.Description)
	s.logger.Info("BGP pending unnumbered peer resolved and added",
		zap.String("neighbor", resolved),
		zap.String("neighbor_interface", ifname),
		zap.String("peer_group", p.PeerGroup),
	)
}

func clonePeerConfig(p bgp.PeerConfig) bgp.PeerConfig {
	cp := p
	cp.Families = slices.Clone(p.Families)
	if p.Bfd != nil {
		b := *p.Bfd
		cp.Bfd = &b
	}
	cp.GracefulRestart = p.GracefulRestart.Clone()
	return cp
}

func (s *Session) pendingPeerStatus(p bgp.PeerConfig) bgp.PeerStatus {
	st := bgp.PeerStatus{
		NeighborInterface: p.NeighborInterface,
		PeerGroup:         p.PeerGroup,
		PeerASN:           p.PeerASN,
		Description:       p.Description,
		LocalAddress:      p.LocalAddress,
		RemotePort:        p.RemotePort,
		HoldTimeSec:       p.HoldTimeSec,
		KeepaliveSec:      p.KeepaliveSec,
		ConnectRetrySec:   p.ConnectRetrySec,
		Families:          slices.Clone(p.Families),
		Passive:           p.Passive,
		AddPathsReceive:   p.AddPathsReceive,
		EbgpMultihop:      p.EbgpMultihop,
		AdminDown:         p.AdminDown,
		AdminState:        "up",
		SessionState:      "active",
		AuthMode:          p.Auth.Mode.Normalized(),
		AuthConfigured:    p.Auth.IsConfigured(),
		TcpAoKeychain:     p.Auth.TcpAoKeychain,
		TcpAoSendID:       p.Auth.TcpAoSendID,
		PendingReason:     s.pendingReason(p.NeighborInterface),
	}
	if st.AdminDown {
		st.AdminState = "down"
		st.SessionState = "idle"
	}
	if p.Bfd != nil && p.Bfd.Enabled {
		b := *p.Bfd
		st.BfdEnabled = true
		st.Bfd = &b
	}
	s.applyPeerDescription(&st)
	return st
}

// resolveLivePeer finds a live GoBGP peer by either its unnumbered interface
// name (Conf.NeighborInterface) or its canonical IP address
// (Conf.NeighborAddress / State.NeighborAddress), and returns the peer along
// with its non-empty resolved neighbor address suitable for GoBGP API requests
// (notably DeletePeer, which panics on empty Address and fails on down links
// if Interface is populated).
//
// GoBGP converts every peer that a ListPeer returns, so the lookup first asks
// for the key alone and lists all peers only when that finds nothing: a peer
// that is not there, or one GoBGP keeps under another form of the key's
// address (an IPv4-mapped address for an IPv4 key).
func (s *Session) resolveLivePeer(ctx context.Context, srv *gobgpsrv.BgpServer, key string, enableAdvertised bool) (*gobgpapi.Peer, string, error) {
	raw := strings.TrimSpace(key)
	canon := canonicalPeerAddr(raw)
	found, err := findLivePeer(ctx, srv, &gobgpapi.ListPeerRequest{
		Address:          canon,
		EnableAdvertised: enableAdvertised,
	}, raw, canon)
	if err == nil && found == nil && canon != "" {
		found, err = findLivePeer(ctx, srv, &gobgpapi.ListPeerRequest{
			EnableAdvertised: enableAdvertised,
		}, raw, canon)
	}
	if err != nil {
		return nil, "", err
	}
	if found == nil {
		return nil, "", nil
	}
	resolved := resolvedAPIPeerAddr(found)
	return found, resolved, nil
}

func findLivePeer(ctx context.Context, srv *gobgpsrv.BgpServer, req *gobgpapi.ListPeerRequest, raw, canon string) (*gobgpapi.Peer, error) {
	var found *gobgpapi.Peer
	err := srv.ListPeer(ctx, req, func(p *gobgpapi.Peer) {
		if found == nil && peerMatchesKey(p, raw, canon) {
			found = p
		}
	})
	return found, err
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
