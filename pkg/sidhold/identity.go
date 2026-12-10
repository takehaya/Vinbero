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

// VRFRef names one VRF object: its name and its vrf_id (pkg/vrf), which is
// never handed out twice. Unbinding and binding a VRF again keeps both; a new
// VRF under an old name gets another id. The zero value names no VRF.
type VRFRef struct {
	Name string
	ID   uint32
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
	return encode("vrf", vrf.field(), number(uint64(action)))
}

// EVPN is the identity of an EVPN SID (End.DT2U, End.DT2M) of bridge domain
// bd, advertised for the VRF vrf.
func EVPN(vrf VRFRef, bd uint16, action uint8) Identity {
	return encode("evpn", vrf.field(), number(uint64(bd)), number(uint64(action)))
}

// Plugin is the identity of a control-plane plugin's local SID: the plugin's
// owner tag, the name it declared the SID under, and the VRF the SID may
// decapsulate into (the zero VRFRef for none).
func Plugin(owner, name string, decap VRFRef) Identity {
	return encode("plugin", quote(owner), quote(name), decap.field())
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
