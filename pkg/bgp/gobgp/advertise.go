package gobgp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"

	"go.uber.org/zap"

	"github.com/google/uuid"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
)

// Advertise injects a VPNv4 / VPNv6 route carrying an SRv6 service SID
// into the BGP RIB. The path is recorded so a later Withdraw can remove
// that exact path.
func (s *Session) Advertise(_ context.Context, r bgp.VPNRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeVPNPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, r.Key())
}

// AdvertiseUnicast injects an IPv6 unicast route.
func (s *Session) AdvertiseUnicast(_ context.Context, r bgp.UnicastRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeUnicastPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: r.Prefix})
}

// ValidateVPNRoute reports whether this route could be encoded, without
// sending it.
//
// It exists for callers that reconcile a set of routes: they withdraw
// before they advertise, so a route that only fails inside the encoder has
// already cost the caller its other routes by the time the failure
// surfaces. Running the same encoder up front gives the same verdict
// without that cost, and without a second copy of its rules that could
// drift from it.
func (s *Session) ValidateVPNRoute(r bgp.VPNRoute) error {
	_, err := encodeVPNPath(r)
	return err
}

// ValidateUnicastRoute is ValidateVPNRoute for IPv6 unicast.
func (s *Session) ValidateUnicastRoute(r bgp.UnicastRoute) error {
	_, err := encodeUnicastPath(r)
	return err
}

// CanonicalRD renders a route distinguisher the one way the wire has it.
//
// 65000:1 and 065000:0001 are the same RD on the wire and different
// strings, and so are 70000:1 and 1.4464:1, so a caller keying anything on the string it was handed -- a
// lease, a diff -- has to canonicalize first or it will treat one route as
// two.
func (s *Session) CanonicalRD(rd string) (string, error) {
	id, err := vpnid.Parse(rd)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// canonicalRouteKey gives advertisements and withdrawals the same identity as their wire NLRI, regardless of the caller's spelling.
func (s *Session) canonicalRouteKey(key bgp.RouteKey) (bgp.RouteKey, error) {
	switch key.Family {
	case bgp.FamilyVPNv4, bgp.FamilyVPNv6:
		rd, err := s.CanonicalRD(key.RD)
		if err != nil {
			return key, fmt.Errorf("parse RD %q: %w", key.RD, err)
		}
		key.RD = rd
	case bgp.FamilyIPv6Unicast:
		key.RD = ""
	default:
		if _, ok := bgp.LookupOpaqueFamily(key.Family); ok {
			if key.OpaqueKey == "" {
				return key, fmt.Errorf("opaque route key for %s is empty", key.Family)
			}
			key.Prefix = ""
			if key.RD != "" {
				rd, err := s.CanonicalRD(key.RD)
				if err != nil {
					return key, fmt.Errorf("parse RD %q: %w", key.RD, err)
				}
				key.RD = rd
			}
			return key, nil
		}
		// EVPN, MUP and SR Policy keys pack the rest of their tuple into
		// Prefix as the caller wrote it; only the RD is put in one form here.
		if key.RD != "" {
			rd, err := s.CanonicalRD(key.RD)
			if err != nil {
				return key, fmt.Errorf("parse RD %q: %w", key.RD, err)
			}
			key.RD = rd
		}
		return key, nil
	}
	// Checked before it is masked: ::ffff:10.0.0.1/0 masks to ::/0, which is
	// another route.
	prefix, err := parseNLRIPrefix(key.Family, key.Prefix)
	if err != nil {
		return key, err
	}
	key.Prefix = prefix.Masked().String()
	return key, nil
}

// Withdraw removes a previously advertised route. Withdrawing a route
// that was never advertised is a no-op so callers can withdraw
// idempotently.
func (s *Session) Withdraw(ctx context.Context, key bgp.RouteKey) error {
	return s.withdrawAs(ctx, key, "")
}

// withdrawAs removes a route on behalf of one producer.
//
// A key another producer put there is left alone. gobgp keeps one local
// path per NLRI, so two producers advertising one NLRI share the entry:
// deleting it on the strength of the wrong one's withdraw removes a route
// that is still wanted, and the producer that owns it goes on believing it
// is advertised. Refusing is not a fix for the overlap, which is a
// configuration problem, but it keeps the overlap from turning into a
// route that nothing will bring back. Only the operator is told
// (heldByAnotherLocked).
func (s *Session) withdrawAs(_ context.Context, key bgp.RouteKey, producer string) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	var err error
	key, err = s.canonicalRouteKey(key)
	if err != nil {
		return err
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	_, ok := s.advertised[key]
	holder := s.producers[key]
	if !ok {
		return nil
	}
	if holder != producer {
		return s.heldByAnotherLocked(key, holder, producer)
	}
	return s.deleteTrackedLocked(srv, key)
}

// heldByAnotherLocked reports the owner of the key to the operator.
// GoBGP may already have withdrawn the path, for example after MAC
// mobility. Other producers get nil so they do not retry a withdraw
// that cannot remove another producer's route. The caller holds s.advMu.
func (s *Session) heldByAnotherLocked(key bgp.RouteKey, holder, producer string) error {
	s.logger.Warn("not withdrawing a route whose key another producer holds",
		zap.String("prefix", key.Prefix),
		zap.String("rd", key.RD),
		zap.String("holder", producerName(holder)),
		zap.String("caller", producerName(producer)))
	if producer != ProducerOperator {
		return nil
	}
	return fmt.Errorf("withdraw %s: %w: %s owns the key, %s cannot withdraw it",
		key.Prefix, bgp.ErrAdvertisedByAnotherProducer, producerName(holder), producerName(producer))
}

// forgetLocked drops the tracking of key. The caller holds s.advMu.
func (s *Session) forgetLocked(key bgp.RouteKey) {
	if wp, ok := s.withdrawals[key]; ok {
		if id := pathIDOf(wp); s.paths[id] == key {
			delete(s.paths, id)
		}
	}
	delete(s.advertised, key)
	delete(s.producers, key)
	delete(s.withdrawals, key)
}

// deleteLocalPathLocked removes the local path advertised under key, by
// the withdrawal of the NLRI the key's path was advertised with
// (s.withdrawals). A key with no path recorded (never advertised, withdrawn
// already, or replaced by another key of the same path) is done. The caller
// holds s.advMu.
//
// Every family goes by NLRI, not by the UUID AddPath returned. gobgp finds
// a path by UUID by walking its whole RIB, every family, for each UUID it
// matches, so withdrawing one route cost the size of the RIB, and
// withdrawing the MACs of a bridge domain, the sessions of a MUP gateway or
// the routes of a VRF one by one cost their number times the size of the
// RIB. A path is found by its NLRI at a cost that does not depend on the
// RIB. gobgp keeps one local path per NLRI, the session records which key
// holds each (s.paths), and lets only the producer holding a key withdraw
// it, so the NLRI names the path the key advertised. gobgp also withdraws a
// local RT2 itself when a received one takes its MAC over (RFC 7432 section
// 15), and then no longer finds it by UUID, so a withdraw by UUID would fail
// for good. By NLRI, the withdraw of a path gobgp already removed changes
// nothing and succeeds.
func (s *Session) deleteLocalPathLocked(srv *gobgpsrv.BgpServer, key bgp.RouteKey) error {
	path, ok := s.withdrawals[key]
	if !ok {
		return nil
	}
	return srv.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{path}})
}

// pathID is how gobgp tells local paths apart: the family and the route key
// of the NLRI, which for every family the session advertises is the NLRI's
// String. A tracking key can differ from it, so two keys can name one path,
// and an advertisement under one of them can replace the other's.
type pathID struct {
	family gobgppkt.Family
	nlri   string
}

func pathIDOf(p *apiutil.Path) pathID {
	return pathID{family: p.Family, nlri: p.Nlri.String()}
}

// WithdrawMany is Withdraw for several routes at once.
func (s *Session) WithdrawMany(ctx context.Context, keys []bgp.RouteKey) []error {
	return s.withdrawManyAs(ctx, keys, "")
}

// withdrawManyAs is withdrawAs for several keys. It returns one error per
// key, in the order of keys, nil for a key withdrawn or never advertised;
// a key held by another producer is left alone and answered as withdrawAs
// does.
//
// The routes go to gobgp in one DeletePath, whatever their family, which
// takes them all or none (it changes the RIB only once every path is
// read). When it fails, each is withdrawn on its own, so one route that
// cannot be withdrawn does not keep the others advertised, and each key
// gets its own error.
func (s *Session) withdrawManyAs(_ context.Context, keys []bgp.RouteKey, producer string) []error {
	errs := make([]error, len(keys))
	srv := s.bgpServer()
	if srv == nil {
		for i := range errs {
			errs[i] = bgp.ErrSessionNotStarted
		}
		return errs
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	var (
		batch []int // indexes into keys
		canon = make([]bgp.RouteKey, len(keys))
		paths []*apiutil.Path
	)
	for i, key := range keys {
		ck, ok := s.ownedKeyLocked(key, producer, &errs[i])
		if !ok {
			continue
		}
		canon[i] = ck
		batch = append(batch, i)
		paths = append(paths, s.withdrawals[ck])
	}
	if len(paths) == 0 {
		return errs
	}
	err := srv.DeletePath(apiutil.DeletePathRequest{Paths: paths})
	if err == nil {
		for _, i := range batch {
			s.forgetLocked(canon[i])
		}
		return errs
	}
	s.logger.Warn("withdraw routes in one call failed; withdrawing them one by one",
		zap.Int("routes", len(paths)), zap.Error(err))
	for _, i := range batch {
		errs[i] = s.deleteTrackedLocked(srv, canon[i])
	}
	return errs
}

// ownedKeyLocked canonicalizes key and reports whether producer holds it,
// so withdrawManyAs withdraws it. A key that cannot be canonicalized sets
// *errp; one never advertised is not withdrawn and is no error; one held by
// another producer is not withdrawn and sets *errp as heldByAnotherLocked
// says. The caller holds s.advMu.
func (s *Session) ownedKeyLocked(key bgp.RouteKey, producer string, errp *error) (bgp.RouteKey, bool) {
	ck, err := s.canonicalRouteKey(key)
	if err != nil {
		*errp = err
		return ck, false
	}
	if _, ok := s.advertised[ck]; !ok {
		return ck, false
	}
	if holder := s.producers[ck]; holder != producer {
		*errp = s.heldByAnotherLocked(ck, holder, producer)
		return ck, false
	}
	return ck, true
}

// deleteTrackedLocked withdraws the tracked route under the canonical key
// and forgets it once gobgp has. The caller holds s.advMu.
func (s *Session) deleteTrackedLocked(srv *gobgpsrv.BgpServer, key bgp.RouteKey) error {
	if err := s.deleteLocalPathLocked(srv, key); err != nil {
		return fmt.Errorf("withdraw %s: %w", key.Prefix, err)
	}
	s.forgetLocked(key)
	return nil
}

// producerName renders a producer for a log line.
func producerName(p string) string {
	if p == "" {
		return "vinbero"
	}
	return p
}

// addAndTrack adds path to the RIB and records its withdrawal under key
// so Withdraw can later delete exactly this path. Re-advertising an
// existing key with the same NLRI is safe: gobgp supersedes the local
// path with that NLRI on AddPath, and the record is simply overwritten
// here. A key whose new path has another NLRI (an RT3
// or RT4 from another originating router) has its old path withdrawn first
// (withdrawReplacedLocked), so no orphan path is left in the RIB either.
func (s *Session) addAndTrack(srv *gobgpsrv.BgpServer, path *apiutil.Path, key bgp.RouteKey) error {
	return s.addAndTrackAs(srv, path, key, "")
}

// addAndTrackAs is addAndTrack on behalf of a named producer.
func (s *Session) addAndTrackAs(srv *gobgpsrv.BgpServer, path *apiutil.Path, key bgp.RouteKey, producer string) error {
	return s.addTrackedPath(srv, path, key, producer, addLocalPath)
}

// addTrackedPath runs add under advMu, between the ownership check and
// recording the installed UUID. Manual routes always use AddPath.
func (s *Session) addTrackedPath(srv *gobgpsrv.BgpServer, path *apiutil.Path, key bgp.RouteKey, producer string, add pathAdder) error {
	var err error
	key, err = s.canonicalRouteKey(key)
	if err != nil {
		return err
	}

	// Keep the RIB operation and its ownership/path commit in one order.
	// Otherwise a completed withdrawal can erase a newer advertisement's
	// tracking entry, or concurrent advertisements can commit stale paths.
	s.advMu.Lock()
	defer s.advMu.Unlock()
	holder, taken := s.producers[key]
	if taken && holder != producer {
		// Refused rather than superseded. There is one local path per
		// NLRI, so taking it over discards the first producer's record: the
		// second producer's withdraw then removes the route outright,
		// while the first goes on believing it is advertising and never
		// puts it back. Whoever got there first keeps it, and the one
		// refused is told why, which is a conflict it can act on.
		return fmt.Errorf("advertise %s: %w: %s holds it; %s cannot originate the same route "+
			"because BGP carries one local path per NLRI",
			key.Prefix, bgp.ErrAdvertisedByAnotherProducer, producerName(holder), producerName(producer))
	}
	if err := s.refuseOtherProducersPathLocked(path, key, producer); err != nil {
		return err
	}
	s.producers[key] = producer

	// The claim is released on every failure path, or a route that was
	// never advertised would keep the key from anyone else forever. A key
	// whose path is still live (a failed re-advertisement) keeps it.
	release := func() {
		if _, live := s.advertised[key]; !live {
			delete(s.producers, key)
		}
	}
	if err := s.withdrawReplacedLocked(srv, key, path); err != nil {
		release()
		return fmt.Errorf("advertise %s: %w", key.Prefix, err)
	}
	id, err := add(srv, path)
	if err != nil {
		release()
		return fmt.Errorf("advertise %s: %w", key.Prefix, err)
	}
	s.recordLocked(key, path, id)
	if producer == ProducerExport && key.Family == bgp.FamilyEVPN && !segmentPathEffective(srv, path, id) {
		return errors.Join(bgp.ErrSegmentPolicy, s.deleteTrackedLocked(srv, key))
	}
	return nil
}

// pathAdder puts a local path in the RIB and returns its UUID.
type pathAdder func(*gobgpsrv.BgpServer, *apiutil.Path) (uuid.UUID, error)

func addLocalPath(srv *gobgpsrv.BgpServer, path *apiutil.Path) (uuid.UUID, error) {
	resps, err := srv.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{path}})
	if err != nil {
		return uuid.Nil, err
	}
	if len(resps) == 0 {
		return uuid.Nil, errors.New("gobgp returned no response")
	}
	return resps[0].UUID, resps[0].Error
}

// AddPath returns a UUID even for a filtered path. Check segment discovery
// and A-D coverage against the effective local path before selecting the ESI.
// Policy on the way to a particular peer remains an operator responsibility.
func segmentPathEffective(srv *gobgpsrv.BgpServer, path *apiutil.Path, id uuid.UUID) bool {
	nlri, ok := path.Nlri.(*gobgppkt.EVPNNLRI)
	if !ok {
		return true
	}
	switch nlri.RouteTypeData.(type) {
	case *gobgppkt.EVPNEthernetAutoDiscoveryRoute, *gobgppkt.EVPNEthernetSegmentRoute:
		attrs := srv.LocalPathAttributes(id)
		return attrs != nil && reflect.DeepEqual(decodeEVPNRoute(path), decodeEVPNRoute(&apiutil.Path{Nlri: nlri, Attrs: attrs}))
	default:
		return true
	}
}

// recordLocked records path, which AddPath has just put in the RIB under
// id, as the path of key. Another key of the same producer that recorded
// the same path is forgotten: AddPath replaced its route, so withdrawing it
// must not remove the one just advertised. The caller holds s.advMu.
func (s *Session) recordLocked(key bgp.RouteKey, path *apiutil.Path, id uuid.UUID) {
	pid := pathIDOf(path)
	if other, ok := s.paths[pid]; ok && other != key {
		s.forgetLocked(other)
	}
	s.paths[pid] = key
	s.advertised[key] = id
	s.withdrawals[key] = &apiutil.Path{Family: path.Family, Nlri: path.Nlri, Withdrawal: true}
}

// refuseOtherProducersPathLocked refuses path when another producer holds
// it under another key, for the reason addAndTrackAs refuses a key another
// producer holds. The caller holds s.advMu.
func (s *Session) refuseOtherProducersPathLocked(path *apiutil.Path, key bgp.RouteKey, producer string) error {
	if path == nil || path.Nlri == nil {
		return nil // AddPath refuses it
	}
	other, ok := s.paths[pathIDOf(path)]
	if !ok || other == key || s.producers[other] == producer {
		return nil
	}
	return fmt.Errorf("advertise %s: %w: %s holds its NLRI; %s cannot originate the same route "+
		"because BGP carries one local path per NLRI",
		key.Prefix, bgp.ErrAdvertisedByAnotherProducer, producerName(s.producers[other]), producerName(producer))
}

// withdrawReplacedLocked withdraws the path key holds when path, which is
// to take its place, has another NLRI. The key of an RT3 or RT4 leaves out
// the originating router, which is part of the NLRI: advertised again from
// another address, the route is a second path in gobgp, not a replacement
// of the first, and once the key holds the second the first could be
// withdrawn by nothing short of a restart. So the first goes before the
// second is added. When the withdraw fails nothing has changed, and the
// key still holds the first. When the add fails after it, which gobgp does
// only while it stops, neither route is advertised and the key holds
// nothing; the error says the route was not advertised. The caller holds
// s.advMu.
func (s *Session) withdrawReplacedLocked(srv *gobgpsrv.BgpServer, key bgp.RouteKey, path *apiutil.Path) error {
	old, ok := s.withdrawals[key]
	if !ok || path == nil || path.Nlri == nil || pathIDOf(old) == pathIDOf(path) {
		return nil
	}
	return s.removeForReplacementLocked(srv, key)
}

// removeForReplacementLocked removes the previous publication but keeps
// the producer's claim until addTrackedPath commits or releases it.
func (s *Session) removeForReplacementLocked(srv *gobgpsrv.BgpServer, key bgp.RouteKey) error {
	old := s.withdrawals[key]
	if err := srv.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{old}}); err != nil {
		return fmt.Errorf("withdraw the route it replaces, %s: %w", old.Nlri, err)
	}
	if pid := pathIDOf(old); s.paths[pid] == key {
		delete(s.paths, pid)
	}
	delete(s.advertised, key)
	delete(s.withdrawals, key)
	return nil
}

// vinberoFamilyToAPI maps a Vinbero Family to a gobgp route family. It
// is the inverse of apiFamilyToVinbero.
func vinberoFamilyToAPI(f bgp.Family) (gobgppkt.Family, error) {
	switch f {
	case bgp.FamilyVPNv4:
		return gobgppkt.RF_IPv4_VPN, nil
	case bgp.FamilyVPNv6:
		return gobgppkt.RF_IPv6_VPN, nil
	case bgp.FamilyIPv4Unicast:
		return gobgppkt.RF_IPv4_UC, nil
	case bgp.FamilyIPv6Unicast:
		return gobgppkt.RF_IPv6_UC, nil
	case bgp.FamilySRPolicyIPv6:
		return gobgppkt.RF_SR_POLICY_IPv6, nil
	case bgp.FamilyEVPN:
		return gobgppkt.RF_EVPN, nil
	case bgp.FamilyMUPIPv4:
		return gobgppkt.RF_MUP_IPv4, nil
	case bgp.FamilyMUPIPv6:
		return gobgppkt.RF_MUP_IPv6, nil
	case bgp.FamilyLS:
		return gobgppkt.RF_LS, nil
	default:
		if spec, ok := bgp.LookupOpaqueFamily(f); ok {
			return gobgppkt.NewFamily(spec.AFI, spec.SAFI), nil
		}
		return 0, fmt.Errorf("unsupported BGP family %q", f)
	}
}

// parseRD parses a route distinguisher for the path encoders. It does not use
// gobgp's parser, which takes 70000:1 for a 2-octet AS and cuts it to 65535:1.
func parseRD(s string) (gobgppkt.RouteDistinguisherInterface, error) {
	id, err := vpnid.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("parse RD: %w", err)
	}
	b := id.RouteDistinguisher()
	return gobgppkt.GetRouteDistinguisher(b[:]), nil
}

// parseRouteTargets parses route-target strings into extended communities.
// Shared by the VPN / EVPN / MUP path encoders. Like parseRD it does not use
// gobgp's parser.
func parseRouteTargets(rts []string) ([]gobgppkt.ExtendedCommunityInterface, error) {
	ecs := make([]gobgppkt.ExtendedCommunityInterface, 0, len(rts))
	for _, rt := range rts {
		id, err := vpnid.Parse(rt)
		if err != nil {
			return nil, fmt.Errorf("parse RT: %w", err)
		}
		b := id.RouteTarget()
		ec, err := gobgppkt.ParseExtended(b[:])
		if err != nil {
			return nil, fmt.Errorf("parse RT %q: %w", rt, err)
		}
		ecs = append(ecs, ec)
	}
	return ecs, nil
}

// vpnEndpointBehavior is the SRv6 endpoint behavior advertised with a
// VPN route: End.DT4 for VPNv4, End.DT6 for VPNv6, unless the route names
// one of its own.
//
// The override is for a plugin advertising a behavior it implements
// itself. The codepoint is not validated against the behaviors vinbero
// knows, because an unrecognized one is exactly the point.
func vpnEndpointBehavior(r bgp.VPNRoute) gobgppkt.SRBehavior {
	if r.EndpointBehavior != 0 {
		return gobgppkt.SRBehavior(r.EndpointBehavior)
	}
	if r.Family == bgp.FamilyVPNv6 {
		return gobgppkt.END_DT6
	}
	return gobgppkt.END_DT4
}

// parseNLRIPrefix parses the prefix of a VPNv4, VPNv6 or IPv6 unicast route
// and checks that it is of the family's address family.
//
// An NLRI is a length and that many bits, so nothing on the wire says which
// address family it was written in. A peer reads 10.0.0.0/24 in an IPv6
// family as a00::/24, and ends the session over an IPv6 prefix longer than 32
// bits in VPNv4. An IPv4-mapped prefix belongs to neither: it is an IPv4 one
// in IPv6 spelling.
func parseNLRIPrefix(f bgp.Family, s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse prefix %q: %w", s, err)
	}
	want := "IPv6"
	if f == bgp.FamilyVPNv4 {
		want = "IPv4"
	}
	if prefix.Addr().Is4In6() || prefix.Addr().Is4() != (f == bgp.FamilyVPNv4) {
		return netip.Prefix{}, fmt.Errorf("%s prefix %q is not %s", f, s, want)
	}
	return prefix, nil
}

// encodeVPNPath builds the gobgp Path for a VPNv4 / VPNv6 advertisement.
// It is the inverse of decodeVPNRoute.
//
// Any other family is refused. gobgp files a path under the family it names
// without looking at the NLRI: a VPN NLRI in the EVPN table panics in gobgp's
// own goroutine, and in another table it goes out as a route of that family.
func encodeVPNPath(r bgp.VPNRoute) (*apiutil.Path, error) {
	if r.Family != bgp.FamilyVPNv4 && r.Family != bgp.FamilyVPNv6 {
		return nil, fmt.Errorf("unsupported BGP family %q for a VPN route (want %s or %s)",
			r.Family, bgp.FamilyVPNv4, bgp.FamilyVPNv6)
	}
	family, err := vinberoFamilyToAPI(r.Family)
	if err != nil {
		return nil, err
	}
	rd, err := parseRD(r.RD)
	if err != nil {
		return nil, err
	}
	prefix, err := parseNLRIPrefix(r.Family, r.Prefix)
	if err != nil {
		return nil, err
	}
	nlri, err := gobgppkt.NewLabeledVPNIPAddrPrefix(prefix.Masked(), *gobgppkt.NewMPLSLabelStack(0), rd)
	if err != nil {
		return nil, fmt.Errorf("build VPN NLRI: %w", err)
	}
	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	// Route targets and the Color Extended Community (RFC 9012 §4.3) are both
	// extended communities; carry them in one attribute. Color != 0 marks the
	// route for SR Policy steering on the receiving headend.
	ecs, err := parseRouteTargets(r.RTs)
	if err != nil {
		return nil, err
	}
	if r.Color != 0 {
		ecs = append(ecs, gobgppkt.NewColorExtended(r.Color))
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}
	if len(r.PrefixSIDSubSubTLVs) > 0 && r.SRv6SID == "" {
		return nil, fmt.Errorf("Prefix-SID Sub-Sub-TLVs require an SRv6 SID")
	}
	if r.SRv6SID != "" {
		psid, err := buildSRv6ServicePrefixSID(
			gobgppkt.TLVTypeSRv6L3Service, r.SRv6SID, vpnEndpointBehavior(r), r.SIDStructure, r.PrefixSIDSubSubTLVs)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, psid)
	}
	if lcAttr, err := buildLargeCommunitiesAttr(r.LargeCommunities); err != nil {
		return nil, err
	} else if lcAttr != nil {
		attrs = append(attrs, lcAttr)
	}
	nh, err := bgp.ValidateNextHop(r.NextHop)
	if err != nil {
		return nil, fmt.Errorf("next hop %w", err)
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(family, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	attrs = append(attrs, mpReach)
	return &apiutil.Path{Family: family, Nlri: nlri, Attrs: attrs}, nil
}

// encodeUnicastPath builds the gobgp Path for an IPv6 unicast
// advertisement.
func encodeUnicastPath(r bgp.UnicastRoute) (*apiutil.Path, error) {
	prefix, err := parseNLRIPrefix(bgp.FamilyIPv6Unicast, r.Prefix)
	if err != nil {
		return nil, err
	}
	nlri, err := gobgppkt.NewIPAddrPrefix(prefix.Masked())
	if err != nil {
		return nil, fmt.Errorf("build IPv6 NLRI: %w", err)
	}
	nh, err := bgp.ValidateNextHop(r.NextHop)
	if err != nil {
		return nil, fmt.Errorf("next hop %w", err)
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
		gobgppkt.RF_IPv6_UC, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	if lcAttr, err := buildLargeCommunitiesAttr(r.LargeCommunities); err != nil {
		return nil, err
	} else if lcAttr != nil {
		attrs = append(attrs, lcAttr)
	}
	attrs = append(attrs, mpReach)
	return &apiutil.Path{
		Family: gobgppkt.RF_IPv6_UC,
		Nlri:   nlri,
		Attrs:  attrs,
	}, nil
}

func buildCustomPrefixSIDSubSubTLVs(in []bgp.PrefixSIDSubSubTLV) ([]gobgppkt.PrefixSIDTLVInterface, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > bgp.MaxPrefixSIDSubSubTLVs {
		return nil, fmt.Errorf("declare %d Prefix-SID Sub-Sub-TLVs, limit %d", len(in), bgp.MaxPrefixSIDSubSubTLVs)
	}
	seen := make(map[uint8]struct{}, len(in))
	out := make([]gobgppkt.PrefixSIDTLVInterface, 0, len(in))
	for _, sub := range in {
		if err := bgp.ValidatePrefixSIDSubSubTLV(sub); err != nil {
			return nil, err
		}
		if _, dup := seen[sub.Type]; dup {
			return nil, fmt.Errorf("duplicate Prefix-SID Sub-Sub-TLV type %d", sub.Type)
		}
		seen[sub.Type] = struct{}{}
		out = append(out, &gobgppkt.PrefixSIDUnknownTLV{
			TLV: gobgppkt.TLV{
				Type:   gobgppkt.TLVType(sub.Type),
				Length: uint16(len(sub.Value)),
			},
			Value: append([]byte(nil), sub.Value...),
		})
	}
	return out, nil
}

func buildLargeCommunitiesAttr(in []bgp.LargeCommunity) (*gobgppkt.PathAttributeLargeCommunities, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > bgp.MaxLargeCommunities {
		return nil, fmt.Errorf("declare %d large communities, limit %d", len(in), bgp.MaxLargeCommunities)
	}
	seen := make(map[bgp.LargeCommunity]struct{}, len(in))
	vals := make([]*gobgppkt.LargeCommunity, 0, len(in))
	for _, lc := range in {
		if _, dup := seen[lc]; dup {
			return nil, fmt.Errorf("duplicate large community %s", lc)
		}
		seen[lc] = struct{}{}
		vals = append(vals, gobgppkt.NewLargeCommunity(lc.GlobalAdmin, lc.LocalData1, lc.LocalData2))
	}
	return gobgppkt.NewPathAttributeLargeCommunities(vals), nil
}

// The names vinbero's own originators advertise under.
//
// They are distinct so the session can tell them apart, and prefixed so
// they cannot collide with a plugin's owner tag, which is what a plugin's
// producer name is.
const (
	// ProducerExport is the auto-advertise path (pkg/bgp/export): the
	// routes vinbero originates because a VRF's own prefixes changed, and
	// the EVPN routes of the bridge domains and segments it exports.
	ProducerExport = "vinbero:export"
	// ProducerOperator is the operator's own advertisements, made over
	// RPC. They are a separate producer from the exporter because they are
	// a separate intent: one follows the routing table, the other is what
	// an operator asked for, and one silently replacing the other is how a
	// route ends up advertised by nobody. Its withdraw of a route another
	// producer holds is an error, which the RPC reports; the other
	// producers' is not (heldByAnotherLocked).
	ProducerOperator = "vinbero:operator"
)

// ProducerSession is a view of a Session that names itself on everything
// it originates.
//
// It exists because gobgp keeps one local path per NLRI: everything
// originating through one session shares that path, so a route two
// producers both advertise is one route, and the second withdraw to
// arrive would otherwise delete what the first still wants. Naming the
// producer is what lets the session tell those apart.
//
// It holds the session rather than embedding it, so it offers only the
// surfaces it actually names. Embedding would have it satisfy the EVPN,
// MUP and SR Policy interfaces through methods that write as the unnamed
// producer, and the compiler would accept it silently -- which is the
// failure this type exists to prevent, in the one form it would not be
// visible.
type ProducerSession struct {
	session  *Session
	producer string
}

var (
	_ bgp.RouteAdvertiser = (*ProducerSession)(nil)
	_ bgp.BatchWithdrawer = (*ProducerSession)(nil)
	_ bgp.BatchWithdrawer = (*Session)(nil)
)

// AsProducer returns a view of this session that names producer on
// everything it advertises, and withdraws only what it advertised.
func (s *Session) AsProducer(producer string) *ProducerSession {
	return &ProducerSession{session: s, producer: producer}
}

// Producer is the name this view advertises under.
func (p *ProducerSession) Producer() string { return p.producer }

// Advertise injects a VPN route on behalf of this producer.
func (p *ProducerSession) Advertise(_ context.Context, r bgp.VPNRoute) error {
	srv := p.session.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeVPNPath(r)
	if err != nil {
		return err
	}
	return p.session.addAndTrackAs(srv, path, r.Key(), p.producer)
}

// AdvertiseUnicast injects an IPv6 unicast route on behalf of this
// producer.
func (p *ProducerSession) AdvertiseUnicast(_ context.Context, r bgp.UnicastRoute) error {
	srv := p.session.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeUnicastPath(r)
	if err != nil {
		return err
	}
	return p.session.addAndTrackAs(srv, path,
		bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: r.Prefix}, p.producer)
}

// Withdraw removes a route this producer advertised, and leaves one
// another producer advertised alone (an error for ProducerOperator only).
func (p *ProducerSession) Withdraw(ctx context.Context, key bgp.RouteKey) error {
	return p.session.withdrawAs(ctx, key, p.producer)
}

// WithdrawMany is Withdraw for several routes at once.
func (p *ProducerSession) WithdrawMany(ctx context.Context, keys []bgp.RouteKey) []error {
	return p.session.withdrawManyAs(ctx, keys, p.producer)
}

// ValidateVPNRoute, ValidateUnicastRoute and CanonicalRD ask the encoder
// the same questions the session would. They carry no producer: whether a
// route can be encoded does not depend on who is originating it, and a
// caller reconciling a set needs the answer before it withdraws anything.
func (p *ProducerSession) ValidateVPNRoute(r bgp.VPNRoute) error {
	return p.session.ValidateVPNRoute(r)
}

func (p *ProducerSession) ValidateUnicastRoute(r bgp.UnicastRoute) error {
	return p.session.ValidateUnicastRoute(r)
}

func (p *ProducerSession) CanonicalRD(rd string) (string, error) {
	return p.session.CanonicalRD(rd)
}
