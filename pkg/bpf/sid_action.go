package bpf

import v1 "github.com/takehaya/vinbero/api/vinbero/v1"

// SidActionClaimsCSID reports whether a SID action takes a function CSID out
// of the locator that contains its address: uA and uB6 (a function inside a NEXT-C-SID
// locator) and the REPLACE-CSID behaviors, whose block + C-SID prefix covers
// a locator's function space as well. The LBS aliases are included because a
// create is checked before its base action is derived. A SID that is not
// /64-shaped fails the locator's ParseSID zero-tail check and claims
// nothing.
func SidActionClaimsCSID(action uint8) bool {
	switch v1.Srv6LocalAction(action) {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE:
		return true
	}
	return false
}
