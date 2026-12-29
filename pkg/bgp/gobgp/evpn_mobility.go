package gobgp

import (
	"github.com/google/uuid"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	pkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func macAdvKey(k bgp.EVPNMACKey) bgp.RouteKey {
	return evpnAdvKey(k.RD, k.EthernetTag, k.MAC, k.IPAddr)
}

func (s *Session) publicationLocked(k bgp.EVPNMACKey) *apiutil.Path {
	key := macAdvKey(k)
	if s.producers[key] != ProducerExport {
		return nil
	}
	return s.withdrawals[key]
}

func macRoute(p *apiutil.Path) (bgp.EVPNMACKey, [10]byte, bool) {
	if p == nil {
		return bgp.EVPNMACKey{}, [10]byte{}, false
	}
	n, ok := p.Nlri.(*pkt.EVPNNLRI)
	if !ok {
		return bgp.EVPNMACKey{}, [10]byte{}, false
	}
	r, ok := n.RouteTypeData.(*pkt.EVPNMacIPAdvertisementRoute)
	if !ok || r.ETag != 0 {
		return bgp.EVPNMACKey{}, [10]byte{}, false
	}
	k := bgp.EVPNMACKey{RD: rdString(r.RD), MAC: r.MacAddress.String()}
	if r.IPAddress.IsValid() && !r.IPAddress.IsUnspecified() {
		k.IPAddr = r.IPAddress.Unmap().String()
	}
	return k, esiToArray(r.ESI), true
}

// MACPublication reports the generation and presence of an export claim.
// A nil UUID means the caller does not own this exact publication.
func (e *evpnProducerSession) MACPublication(k bgp.EVPNMACKey, esi [10]byte) (uuid.UUID, bool) {
	s := e.session
	srv := s.bgpServer()
	if srv == nil || e.producer != ProducerExport {
		return uuid.Nil, false
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	// The exporter already supplies canonical fields. For a legacy MAC
	// the whole key fits in a stack buffer. The live UUID is sufficient
	// to skip repair. Crossing repair always requests a nonzero ESI and
	// a missing path is always decoded and checked below.
	if esi == ([10]byte{}) && k.EthernetTag == 0 && len(k.MAC) == 17 && k.IPAddr == "" {
		key := bgp.RouteKey{Family: bgp.FamilyEVPN, RD: k.RD, Prefix: "evpn-rt2:0:" + k.MAC}
		if id := s.advertised[key]; id != uuid.Nil && s.producers[key] == ProducerExport && srv.HasLocalPath(id) {
			if !zeroMACPath(s.withdrawals[key]) {
				return uuid.Nil, false
			}
			return id, true
		}
	}
	key := macAdvKey(k)
	id := s.advertised[key]
	if id == uuid.Nil || s.producers[key] != ProducerExport {
		return uuid.Nil, false
	}
	got, wire, ok := macRoute(s.withdrawals[key])
	if !ok || got != k || wire != esi {
		return uuid.Nil, false
	}
	return id, srv.HasLocalPath(id)
}

// RestoreMAC rechecks the claim while the exporter holds its own lock.
// GoBGP makes the only decision about competing paths, under its MAC lock.
func (e *evpnProducerSession) RestoreMAC(r bgp.EVPNRoute, physical [10]byte, missing uuid.UUID) (uint32, bool, error) {
	path, err := encodeEVPNMacPath(r)
	if err != nil {
		return 0, false, err
	}
	k, wire, ok := macRoute(path)
	if !ok || missing == uuid.Nil || e.producer != ProducerExport {
		return 0, false, nil
	}
	s := e.session
	srv := s.bgpServer()
	if srv == nil {
		return 0, false, bgp.ErrSessionNotStarted
	}
	key := macAdvKey(k)
	s.advMu.Lock()
	defer s.advMu.Unlock()
	got, esi, owned := macRoute(s.publicationLocked(k))
	if !owned || got != k || esi != wire || s.advertised[key] != missing || srv.HasLocalPath(missing) {
		return 0, false, nil
	}
	res, err := srv.RestoreEVPNMacPathOnSegment(path, physical)
	if err != nil || res == nil {
		return 0, false, err
	}
	s.recordLocked(key, path, res.UUID)
	return res.Sequence, true, nil
}

func zeroMACPath(path *apiutil.Path) bool {
	if path == nil {
		return false
	}
	n, ok := path.Nlri.(*pkt.EVPNNLRI)
	if !ok {
		return false
	}
	m, ok := n.RouteTypeData.(*pkt.EVPNMacIPAdvertisementRoute)
	return ok && m.ETag == 0 && esiToArray(m.ESI) == ([10]byte{}) && (!m.IPAddress.IsValid() || m.IPAddress.IsUnspecified())
}
