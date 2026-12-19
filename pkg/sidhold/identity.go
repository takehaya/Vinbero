// Package sidhold names who installs a local SID.
//
// Every producer of local SIDs installs them under an Identity: an
// auto-advertise VRF, an EVPN bridge domain, a control-plane plugin's
// declaration, or an operator's request. Two installs of the same thing get
// the same Identity across restarts and upgrades, and two different things
// never do, so the address a removed SID leaves behind can be kept for
// whoever installed it.
//
// An Identity is a canonical ASCII string that Vinbero alone defines: a kind,
// then fields in a fixed order joined by ':' (encode). A name is quoted with
// only ASCII left as is (strconv.QuoteToASCII), so the string depends neither
// on the Unicode tables of the Go release that built it nor on any wire
// encoding or map order. A VRF is named by its object (VRFRef): name and
// vrf_id, so a VRF deleted and made again under the same name is another VRF.
// A VRF whose vrf_id is not on disk yet cannot be told from a later one, so
// an identity naming it is Unknown.
package sidhold

import (
	"strconv"
	"strings"
)

// Identity names who installed a SID. It is built only by the constructors
// below; the zero value is Anonymous.
type Identity string

// Anonymous is the identity of an install that names no owner: test helpers
// and callers that predate identities.
const Anonymous Identity = ""

// Unknown is the identity of a SID installed for a VRF whose vrf_id is not
// on disk yet: after a crash that id may go to another VRF of the same name,
// so the SID cannot be told from that VRF's. It matches no install: a removed
// SID with this identity is kept from everyone until its hold ends or is
// released, which costs availability only.
const Unknown Identity = "unknown"

// VRFRef names one VRF object: its name and its vrf_id (pkg/vrf), which is
// never handed out twice once it is on disk (Saved, vrf.Manager.Saved).
// Unbinding and binding a VRF again keeps both; a new VRF under an old name
// gets another id. The zero value names no VRF; a named VRFRef that is not
// Saved makes the identity naming it Unknown.
type VRFRef struct {
	Name  string
	ID    uint32
	Saved bool
}

// unsaved reports a VRF that is named but whose id is not on disk.
func (r VRFRef) unsaved() bool {
	return r != (VRFRef{}) && !r.Saved
}

func (r VRFRef) field() string {
	if r == (VRFRef{}) {
		return "-"
	}
	return quote(r.Name) + "#" + strconv.FormatUint(uint64(r.ID), 10)
}

// VRF is the identity of an auto-advertise service SID (End.DT4, End.DT6) of
// the VRF vrf. action is the SID's srv6_local_action.
func VRF(vrf VRFRef, action uint8) Identity {
	if vrf.unsaved() {
		return Unknown
	}
	return encode("vrf", vrf.field(), number(uint64(action)))
}

// EVPN is the identity of an EVPN SID (End.DT2U, End.DT2M) of bridge domain
// bd, advertised for the VRF vrf.
func EVPN(vrf VRFRef, bd uint16, action uint8) Identity {
	if vrf.unsaved() {
		return Unknown
	}
	return encode("evpn", vrf.field(), number(uint64(bd)), number(uint64(action)))
}

// Plugin is the identity of a control-plane plugin's local SID: the plugin's
// owner tag, the name it declared the SID under, the VRF the SID may
// decapsulate into (the zero VRFRef for none), and the generation of the
// name it was installed for. A name moved to another address while its old
// SID still serves gets a new generation (pkg/cplane), so the old address,
// once removed and held, is never taken back by the newer SID. Generation 0
// is spelled without the field, exactly as before generations existed; a
// later one appends it, which no generation 0 identity can end with.
func Plugin(owner, name string, decap VRFRef, generation uint32) Identity {
	if decap.unsaved() {
		return Unknown
	}
	if generation == 0 {
		return encode("plugin", quote(owner), quote(name), decap.field())
	}
	return encode("plugin", quote(owner), quote(name), decap.field(), number(uint64(generation)))
}

// Operator is the identity of a SID created over the API. digest (lower-case
// hex) identifies the request apart from the address it was installed at, so
// the same request made again is the same identity.
func Operator(digest string) Identity {
	return encode("rpc", digest)
}

// encode is the one place an Identity is spelled.
func encode(kind string, fields ...string) Identity {
	return Identity(kind + ":" + strings.Join(fields, ":"))
}

func quote(s string) string { return strconv.QuoteToASCII(s) }

func number(n uint64) string { return strconv.FormatUint(n, 10) }
