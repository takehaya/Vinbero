package netresource

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

type ManagedBgpPrefixMatch struct {
	CIDR          string `json:"cidr"`
	MaskLengthMin uint8  `json:"mask_length_min,omitempty"`
	MaskLengthMax uint8  `json:"mask_length_max,omitempty"`
}

type ManagedBgpDefinedSet struct {
	Type     string                  `json:"type"`
	Name     string                  `json:"name"`
	List     []string                `json:"list,omitempty"`
	Prefixes []ManagedBgpPrefixMatch `json:"prefixes,omitempty"`
}

func (d *ManagedBgpDefinedSet) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpDefinedSet
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_defined_sets: %w (a newer vinberod may have written it)", err)
	}
	*d = ManagedBgpDefinedSet(v)
	return nil
}

type ManagedBgpMatchSetRef struct {
	Name   string `json:"name"`
	Option string `json:"option,omitempty"`
}

type ManagedBgpAsPathLengthMatch struct {
	Op    string `json:"op"`
	Value uint32 `json:"value"`
}

type ManagedBgpPolicyConditions struct {
	PrefixSet         ManagedBgpMatchSetRef       `json:"prefix_set,omitzero"`
	NeighborSet       ManagedBgpMatchSetRef       `json:"neighbor_set,omitzero"`
	AsPathSet         ManagedBgpMatchSetRef       `json:"as_path_set,omitzero"`
	CommunitySet      ManagedBgpMatchSetRef       `json:"community_set,omitzero"`
	ExtCommunitySet   ManagedBgpMatchSetRef       `json:"ext_community_set,omitzero"`
	LargeCommunitySet ManagedBgpMatchSetRef       `json:"large_community_set,omitzero"`
	AsPathLength      ManagedBgpAsPathLengthMatch `json:"as_path_length,omitzero"`
	Families          []string                    `json:"families,omitempty"`
}

type ManagedBgpCommunityModAction struct {
	Op     string   `json:"op,omitempty"`
	Values []string `json:"values,omitempty"`
}

type ManagedBgpMedModAction struct {
	Op    string `json:"op,omitempty"`
	Value int64  `json:"value,omitempty"`
}

type ManagedBgpAsPrependAction struct {
	ASN    uint32 `json:"asn,omitempty"`
	Repeat uint8  `json:"repeat,omitempty"`
}

type ManagedBgpPolicyActions struct {
	Disposition    string                       `json:"disposition,omitempty"`
	LocalPref      uint32                       `json:"local_pref,omitempty"`
	Med            ManagedBgpMedModAction       `json:"med,omitzero"`
	AsPrepend      ManagedBgpAsPrependAction    `json:"as_prepend,omitzero"`
	Community      ManagedBgpCommunityModAction `json:"community,omitzero"`
	ExtCommunity   ManagedBgpCommunityModAction `json:"ext_community,omitzero"`
	LargeCommunity ManagedBgpCommunityModAction `json:"large_community,omitzero"`
	NextHop        string                       `json:"next_hop,omitempty"`
}

type ManagedBgpPolicyStatement struct {
	Name       string                     `json:"name"`
	Conditions ManagedBgpPolicyConditions `json:"conditions,omitzero"`
	Actions    ManagedBgpPolicyActions    `json:"actions,omitzero"`
}

type ManagedBgpRoutePolicy struct {
	Name       string                      `json:"name"`
	Statements []ManagedBgpPolicyStatement `json:"statements,omitempty"`
}

func (p *ManagedBgpRoutePolicy) UnmarshalJSON(data []byte) error {
	v, err := decodeStrictRoutePolicy(data)
	if err != nil {
		return fmt.Errorf("runtime_bgp_policies: %w (a newer vinberod may have written it)", err)
	}
	*p = v
	return nil
}

type ManagedBgpPolicyAssignment struct {
	Target        string   `json:"target"`
	Direction     string   `json:"direction"`
	Policies      []string `json:"policies,omitempty"`
	DefaultAction string   `json:"default_action"`
}

func (a *ManagedBgpPolicyAssignment) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpPolicyAssignment
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_policy_assignments: %w (a newer vinberod may have written it)", err)
	}
	*a = ManagedBgpPolicyAssignment(v)
	return nil
}

func (m *ResourceManager) RuntimeBgpDefinedSets() []ManagedBgpDefinedSet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBgpDefinedSets(m.state.RuntimeBgpDefinedSets)
}

func (m *ResourceManager) SaveRuntimeBgpDefinedSets(sets []ManagedBgpDefinedSet) error {
	c := cloneBgpDefinedSets(sets)
	slices.SortFunc(c, func(a, b ManagedBgpDefinedSet) int {
		if d := cmp.Compare(a.Type, b.Type); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpDefinedSet { return &s.RuntimeBgpDefinedSets }, c, "BGP defined sets")
}

func (m *ResourceManager) RuntimeBgpPolicies() []ManagedBgpRoutePolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBgpRoutePolicies(m.state.RuntimeBgpPolicies)
}

func (m *ResourceManager) SaveRuntimeBgpPolicies(policies []ManagedBgpRoutePolicy) error {
	c := cloneBgpRoutePolicies(policies)
	slices.SortFunc(c, func(a, b ManagedBgpRoutePolicy) int {
		return cmp.Compare(a.Name, b.Name)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpRoutePolicy { return &s.RuntimeBgpPolicies }, c, "BGP route policies")
}

func (m *ResourceManager) RuntimeBgpPolicyAssignments() []ManagedBgpPolicyAssignment {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBgpPolicyAssignments(m.state.RuntimeBgpPolicyAssignments)
}

func (m *ResourceManager) SaveRuntimeBgpPolicyAssignments(assignments []ManagedBgpPolicyAssignment) error {
	c := cloneBgpPolicyAssignments(assignments)
	slices.SortFunc(c, func(a, b ManagedBgpPolicyAssignment) int {
		if d := cmp.Compare(a.Target, b.Target); d != 0 {
			return d
		}
		return cmp.Compare(a.Direction, b.Direction)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpPolicyAssignment { return &s.RuntimeBgpPolicyAssignments }, c, "BGP policy assignments")
}

func cloneBgpDefinedSets(in []ManagedBgpDefinedSet) []ManagedBgpDefinedSet {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedBgpDefinedSet, len(in))
	for i, d := range in {
		d.List = slices.Clone(d.List)
		d.Prefixes = slices.Clone(d.Prefixes)
		out[i] = d
	}
	return out
}

func cloneBgpRoutePolicies(in []ManagedBgpRoutePolicy) []ManagedBgpRoutePolicy {
	if len(in) == 0 {
		return nil
	}
	totalStmts := 0
	totalStrings := 0
	for i := range in {
		totalStmts += len(in[i].Statements)
		for j := range in[i].Statements {
			st := &in[i].Statements[j]
			totalStrings += len(st.Conditions.Families) +
				len(st.Actions.Community.Values) +
				len(st.Actions.ExtCommunity.Values) +
				len(st.Actions.LargeCommunity.Values)
		}
	}
	stmtArena := make([]ManagedBgpPolicyStatement, 0, totalStmts)
	strArena := make([]string, 0, totalStrings)
	cloneStrings := func(src []string) []string {
		if len(src) == 0 {
			return nil
		}
		start := len(strArena)
		strArena = append(strArena, src...)
		return strArena[start : start+len(src) : start+len(src)]
	}
	out := make([]ManagedBgpRoutePolicy, len(in))
	for i := range in {
		p := &in[i]
		start := len(stmtArena)
		for j := range p.Statements {
			st := p.Statements[j]
			st.Conditions.Families = cloneStrings(st.Conditions.Families)
			st.Actions.Community.Values = cloneStrings(st.Actions.Community.Values)
			st.Actions.ExtCommunity.Values = cloneStrings(st.Actions.ExtCommunity.Values)
			st.Actions.LargeCommunity.Values = cloneStrings(st.Actions.LargeCommunity.Values)
			stmtArena = append(stmtArena, st)
		}
		var stmts []ManagedBgpPolicyStatement
		if len(p.Statements) > 0 {
			stmts = stmtArena[start : start+len(p.Statements) : start+len(p.Statements)]
		}
		out[i] = ManagedBgpRoutePolicy{Name: p.Name, Statements: stmts}
	}
	return out
}

func cloneBgpPolicyAssignments(in []ManagedBgpPolicyAssignment) []ManagedBgpPolicyAssignment {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedBgpPolicyAssignment, len(in))
	for i, a := range in {
		a.Policies = slices.Clone(a.Policies)
		out[i] = a
	}
	return out
}

// Single-pass strict JSON decoder for ManagedBgpRoutePolicy. Avoids both
// json.NewDecoder's streaming buffer copies and reflection-based re-parsing on
// large policy tables while refusing unknown fields at every nesting depth.

type policyJSONDecoder struct {
	b []byte
	i int
}

var internedPolicyTokens = map[string]string{
	"accept":         "accept",
	"reject":         "reject",
	"any":            "any",
	"all":            "all",
	"invert":         "invert",
	"set":            "set",
	"add":            "add",
	"remove":         "remove",
	"replace":        "replace",
	"eq":             "eq",
	"ge":             "ge",
	"le":             "le",
	"self":           "self",
	"ipv4_unicast":   "ipv4_unicast",
	"ipv6_unicast":   "ipv6_unicast",
	"vpnv4":          "vpnv4",
	"vpnv6":          "vpnv6",
	"evpn":           "evpn",
	"sr_policy_ipv6": "sr_policy_ipv6",
	"mup_ipv4":       "mup_ipv4",
	"mup_ipv6":       "mup_ipv6",
	"ls":             "ls",
}

func decodeStrictRoutePolicy(data []byte) (ManagedBgpRoutePolicy, error) {
	d := policyJSONDecoder{b: data}
	d.skipWS()
	if d.consumeNull() {
		return ManagedBgpRoutePolicy{}, nil
	}
	var out ManagedBgpRoutePolicy
	open, err := d.openObject()
	if err != nil || !open {
		return out, err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return ManagedBgpRoutePolicy{}, err
		}
		switch string(key) {
		case "name":
			if out.Name, err = d.readString(); err != nil {
				return ManagedBgpRoutePolicy{}, err
			}
		case "statements":
			if out.Statements, err = d.readStatements(); err != nil {
				return ManagedBgpRoutePolicy{}, err
			}
		default:
			return ManagedBgpRoutePolicy{}, fmt.Errorf("json: unknown field %q", string(key))
		}
		more, err := d.nextObjectField()
		if err != nil {
			return ManagedBgpRoutePolicy{}, err
		}
		if !more {
			break
		}
	}
	d.skipWS()
	if d.i != len(d.b) {
		return ManagedBgpRoutePolicy{}, errors.New("unexpected trailing JSON content")
	}
	return out, nil
}

func (d *policyJSONDecoder) readStatements() ([]ManagedBgpPolicyStatement, error) {
	if d.consumeNull() {
		return nil, nil
	}
	if err := d.expectByte('['); err != nil {
		return nil, err
	}
	d.skipWS()
	if d.i < len(d.b) && d.b[d.i] == ']' {
		d.i++
		return []ManagedBgpPolicyStatement{}, nil
	}
	est := max(8, min(1024, (len(d.b)-d.i)/256))
	out := make([]ManagedBgpPolicyStatement, 0, est)
	for {
		st, err := d.readStatement()
		if err != nil {
			return nil, err
		}
		out = append(out, st)
		more, err := d.nextArrayItem()
		if err != nil {
			return nil, err
		}
		if !more {
			return out, nil
		}
	}
}

func (d *policyJSONDecoder) readStatement() (ManagedBgpPolicyStatement, error) {
	var st ManagedBgpPolicyStatement
	if d.consumeNull() {
		return st, nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return st, err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return st, err
		}
		switch string(key) {
		case "name":
			if st.Name, err = d.readString(); err != nil {
				return st, err
			}
		case "conditions":
			if st.Conditions, err = d.readConditions(); err != nil {
				return st, err
			}
		case "actions":
			if st.Actions, err = d.readActions(); err != nil {
				return st, err
			}
		default:
			return st, fmt.Errorf("json: unknown field %q", string(key))
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return st, err
		}
	}
}

func (d *policyJSONDecoder) readConditions() (ManagedBgpPolicyConditions, error) {
	var c ManagedBgpPolicyConditions
	if d.consumeNull() {
		return c, nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return c, err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return c, err
		}
		switch string(key) {
		case "prefix_set":
			err = d.readMatchSetRefInto(&c.PrefixSet)
		case "neighbor_set":
			err = d.readMatchSetRefInto(&c.NeighborSet)
		case "as_path_set":
			err = d.readMatchSetRefInto(&c.AsPathSet)
		case "community_set":
			err = d.readMatchSetRefInto(&c.CommunitySet)
		case "ext_community_set":
			err = d.readMatchSetRefInto(&c.ExtCommunitySet)
		case "large_community_set":
			err = d.readMatchSetRefInto(&c.LargeCommunitySet)
		case "as_path_length":
			err = d.readAsPathLengthInto(&c.AsPathLength)
		case "families":
			c.Families, err = d.readStringSlice()
		default:
			return c, fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return c, err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return c, err
		}
	}
}

func (d *policyJSONDecoder) readMatchSetRefInto(dst *ManagedBgpMatchSetRef) error {
	if d.consumeNull() {
		return nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return err
		}
		switch string(key) {
		case "name":
			dst.Name, err = d.readString()
		case "option":
			dst.Option, err = d.readString()
		default:
			return fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return err
		}
	}
}

func (d *policyJSONDecoder) readAsPathLengthInto(dst *ManagedBgpAsPathLengthMatch) error {
	if d.consumeNull() {
		return nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return err
		}
		switch string(key) {
		case "op":
			dst.Op, err = d.readString()
		case "value":
			var v uint64
			v, err = d.readUint(32)
			dst.Value = uint32(v)
		default:
			return fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return err
		}
	}
}

func (d *policyJSONDecoder) readActions() (ManagedBgpPolicyActions, error) {
	var a ManagedBgpPolicyActions
	if d.consumeNull() {
		return a, nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return a, err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return a, err
		}
		switch string(key) {
		case "disposition":
			a.Disposition, err = d.readString()
		case "local_pref":
			var v uint64
			v, err = d.readUint(32)
			a.LocalPref = uint32(v)
		case "med":
			err = d.readMedInto(&a.Med)
		case "as_prepend":
			err = d.readAsPrependInto(&a.AsPrepend)
		case "community":
			err = d.readCommModInto(&a.Community)
		case "ext_community":
			err = d.readCommModInto(&a.ExtCommunity)
		case "large_community":
			err = d.readCommModInto(&a.LargeCommunity)
		case "next_hop":
			a.NextHop, err = d.readString()
		default:
			return a, fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return a, err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return a, err
		}
	}
}

func (d *policyJSONDecoder) readMedInto(dst *ManagedBgpMedModAction) error {
	if d.consumeNull() {
		return nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return err
		}
		switch string(key) {
		case "op":
			dst.Op, err = d.readString()
		case "value":
			dst.Value, err = d.readInt64()
		default:
			return fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return err
		}
	}
}

func (d *policyJSONDecoder) readAsPrependInto(dst *ManagedBgpAsPrependAction) error {
	if d.consumeNull() {
		return nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return err
		}
		switch string(key) {
		case "asn":
			var v uint64
			v, err = d.readUint(32)
			dst.ASN = uint32(v)
		case "repeat":
			var v uint64
			v, err = d.readUint(8)
			dst.Repeat = uint8(v)
		default:
			return fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return err
		}
	}
}

func (d *policyJSONDecoder) readCommModInto(dst *ManagedBgpCommunityModAction) error {
	if d.consumeNull() {
		return nil
	}
	open, err := d.openObject()
	if err != nil || !open {
		return err
	}
	for {
		key, err := d.readFieldKey()
		if err != nil {
			return err
		}
		switch string(key) {
		case "op":
			dst.Op, err = d.readString()
		case "values":
			dst.Values, err = d.readStringSlice()
		default:
			return fmt.Errorf("json: unknown field %q", string(key))
		}
		if err != nil {
			return err
		}
		more, err := d.nextObjectField()
		if err != nil || !more {
			return err
		}
	}
}

func (d *policyJSONDecoder) skipWS() {
	for d.i < len(d.b) {
		switch d.b[d.i] {
		case ' ', '\t', '\n', '\r':
			d.i++
		default:
			return
		}
	}
}

func (d *policyJSONDecoder) consumeNull() bool {
	if d.i+4 <= len(d.b) && string(d.b[d.i:d.i+4]) == "null" {
		d.i += 4
		return true
	}
	return false
}

func (d *policyJSONDecoder) expectByte(want byte) error {
	if d.i >= len(d.b) || d.b[d.i] != want {
		return fmt.Errorf("unexpected JSON token (expected %q)", want)
	}
	d.i++
	return nil
}

func (d *policyJSONDecoder) openObject() (bool, error) {
	if err := d.expectByte('{'); err != nil {
		return false, err
	}
	d.skipWS()
	if d.i < len(d.b) && d.b[d.i] == '}' {
		d.i++
		return false, nil
	}
	return true, nil
}

func (d *policyJSONDecoder) readFieldKey() ([]byte, error) {
	key, err := d.readRawKeyBytes()
	if err != nil {
		return nil, err
	}
	d.skipWS()
	if err := d.expectByte(':'); err != nil {
		return nil, err
	}
	d.skipWS()
	return key, nil
}

func (d *policyJSONDecoder) nextObjectField() (bool, error) {
	d.skipWS()
	if d.i >= len(d.b) {
		return false, errors.New("unexpected end of JSON object")
	}
	if d.b[d.i] == ',' {
		d.i++
		d.skipWS()
		return true, nil
	}
	if err := d.expectByte('}'); err != nil {
		return false, err
	}
	return false, nil
}

func (d *policyJSONDecoder) nextArrayItem() (bool, error) {
	d.skipWS()
	if d.i >= len(d.b) {
		return false, errors.New("unexpected end of JSON array")
	}
	if d.b[d.i] == ',' {
		d.i++
		d.skipWS()
		return true, nil
	}
	if err := d.expectByte(']'); err != nil {
		return false, err
	}
	return false, nil
}

func (d *policyJSONDecoder) readRawKeyBytes() ([]byte, error) {
	if err := d.expectByte('"'); err != nil {
		return nil, err
	}
	start := d.i - 1
	escaped := false
	for d.i < len(d.b) {
		c := d.b[d.i]
		if c == '\\' {
			escaped = true
			d.i += 2
			continue
		}
		if c == '"' {
			raw := d.b[start+1 : d.i]
			d.i++
			if !escaped {
				return raw, nil
			}
			var s string
			if err := json.Unmarshal(d.b[start:d.i], &s); err != nil {
				return nil, err
			}
			return []byte(s), nil
		}
		d.i++
	}
	return nil, errors.New("unterminated JSON string")
}

func (d *policyJSONDecoder) readString() (string, error) {
	if d.consumeNull() {
		return "", nil
	}
	raw, err := d.readRawKeyBytes()
	if err != nil {
		return "", err
	}
	if interned, ok := internedPolicyTokens[string(raw)]; ok {
		return interned, nil
	}
	return string(raw), nil
}

func (d *policyJSONDecoder) readStringSlice() ([]string, error) {
	if d.consumeNull() {
		return nil, nil
	}
	if err := d.expectByte('['); err != nil {
		return nil, err
	}
	d.skipWS()
	if d.i < len(d.b) && d.b[d.i] == ']' {
		d.i++
		return []string{}, nil
	}
	out := make([]string, 0, 4)
	for {
		s, err := d.readString()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
		more, err := d.nextArrayItem()
		if err != nil {
			return nil, err
		}
		if !more {
			return out, nil
		}
	}
}

func (d *policyJSONDecoder) readUint(bits int) (uint64, error) {
	if d.consumeNull() {
		return 0, nil
	}
	start := d.i
	var maxVal uint64 = 1<<uint(bits) - 1
	var n uint64
	for d.i < len(d.b) && d.b[d.i] >= '0' && d.b[d.i] <= '9' {
		digit := uint64(d.b[d.i] - '0')
		if n > (maxVal-digit)/10 {
			return 0, strconv.ErrRange
		}
		n = n*10 + digit
		d.i++
	}
	if d.i == start {
		return 0, errors.New("expected unsigned JSON integer")
	}
	return n, nil
}

func (d *policyJSONDecoder) readInt64() (int64, error) {
	if d.consumeNull() {
		return 0, nil
	}
	start := d.i
	neg := false
	if d.i < len(d.b) && d.b[d.i] == '-' {
		neg = true
		d.i++
	}
	numStart := d.i
	var n uint64
	for d.i < len(d.b) && d.b[d.i] >= '0' && d.b[d.i] <= '9' {
		digit := uint64(d.b[d.i] - '0')
		if n > (uint64(1<<63)-digit)/10 {
			return 0, strconv.ErrRange
		}
		n = n*10 + digit
		d.i++
	}
	if d.i == numStart {
		return 0, fmt.Errorf("expected signed JSON integer at %d", start)
	}
	if neg {
		if n > uint64(1<<63) {
			return 0, strconv.ErrRange
		}
		return -int64(n), nil
	}
	if n >= uint64(1<<63) {
		return 0, strconv.ErrRange
	}
	return int64(n), nil
}
