// Package sidhold names who installs a local SID.
//
// Every producer of local SIDs installs them under an Identity: an
// auto-advertise VRF, an EVPN bridge domain, a control-plane plugin's
// declaration, or an operator's request. Two installs of the same thing get
// the same Identity across restarts, and two different things never do, so
// the address a removed SID leaves behind can be kept for whoever installed it.
package sidhold

import (
	"fmt"
	"strconv"
)

// Identity names who installed a SID. It is built only by the constructors
// below; the zero value is Anonymous. Names are quoted with only ASCII
// left as is (strconv.QuoteToASCII), so an identity does not depend on the
// Unicode tables of the Go release that built it.
type Identity string

// Anonymous is the identity of an install that names no owner: test helpers
// and callers that predate identities.
const Anonymous Identity = ""

// VRF is the identity of an auto-advertise service SID (End.DT4, End.DT6) of
// the VRF named vrf. action is the SID's srv6_local_action.
func VRF(vrf string, action uint8) Identity {
	return Identity("vrf:" + strconv.QuoteToASCII(vrf) + ":" + strconv.Itoa(int(action)))
}

// EVPN is the identity of an EVPN SID (End.DT2U, End.DT2M) of bridge domain
// bd, advertised for the VRF named vrf.
func EVPN(vrf string, bd uint16, action uint8) Identity {
	return Identity(fmt.Sprintf("evpn:%+q:%d:%d", vrf, bd, action))
}

// Plugin is the identity of a control-plane plugin's local SID: the plugin's
// owner tag, the name it declared the SID under, and the VRF the SID may
// decapsulate into ("" for none).
func Plugin(owner, name, decapVRF string) Identity {
	return Identity(fmt.Sprintf("plugin:%+q:%+q:%+q", owner, name, decapVRF))
}

// Operator is the identity of a SID created over the API. digest identifies
// the request apart from the address it was installed at, so the same
// request made again is the same identity.
func Operator(digest string) Identity {
	return Identity("rpc:" + digest)
}
