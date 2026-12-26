package bpf

import (
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// ReplaceServiceSID describes the indexed addresses a REPLACE service
// accepts. The prefix alone does not tell us the CSID width.
type ReplaceServiceSID struct {
	Prefix netip.Prefix
	Width  uint8
	VRF    string
	BdID   uint16
}

// CreateReplaceServiceSID records the service under the same lock as the
// prefix write so a concurrent create at an index sees it immediately.
func (m *MapOperations) CreateReplaceServiceSID(service ReplaceServiceSID, entry *SidFunctionEntry, aux *SidAuxEntry, id sidhold.Identity) error {
	if id == sidhold.Anonymous {
		return ErrNoSIDIdentity
	}
	return m.createSidFunction(service.Prefix.String(), entry, aux, OwnerBuiltin, id, &service)
}

// TrackRetainedServiceSID restores the index of a pinned service at boot.
func (m *MapOperations) TrackRetainedServiceSID(service ReplaceServiceSID) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	m.trackReplaceServiceLocked(service)
}

func (m *MapOperations) trackReplaceServiceLocked(service ReplaceServiceSID) {
	if !service.Prefix.Addr().Is6() || (service.Width != 16 && service.Width != 32) {
		return
	}
	if m.replaceServices == nil {
		m.replaceServices = make(map[[16]byte]ReplaceServiceSID)
	}
	m.replaceServices[service.Prefix.Addr().As16()] = service
}

func (m *MapOperations) forgetReplaceServiceLocked(key *LpmKeyV6) {
	// Retiring the /128 during migration must leave the prefix tracked.
	if s, ok := m.replaceServices[key.Addr]; ok && s.Prefix.Bits() == int(key.Prefixlen) {
		delete(m.replaceServices, key.Addr)
	}
}

func (m *MapOperations) warnShadowedServiceLocked(key *LpmKeyV6) {
	// A REPLACE function ends by bit 120. The last byte of the masked
	// key is the first index the new prefix can match.
	addr := key.Addr
	index := addr[15]
	addr[15] = 0
	s, ok := m.replaceServices[addr]
	if !ok || int(key.Prefixlen) <= s.Prefix.Bits() || int(index) >= 128/int(s.Width) {
		return
	}
	m.sidLog().Warn("SID shadows a REPLACE service index; a peer using compression can reach the new entry with this index",
		zap.String("prefix", lpmKeyV6ToString(key)), zap.String("service_sid", s.Prefix.Addr().String()),
		zap.String("vrf", s.VRF), zap.Uint16("bd_id", s.BdID), zap.Uint8("index", index))
}
