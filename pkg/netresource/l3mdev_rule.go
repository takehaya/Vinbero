package netresource

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// The l3mdev rule (`from all lookup [l3mdev-table]`) sends a lookup whose
// input or output device is enslaved to a VRF to that VRF's table. The
// kernel adds it with the first VRF device of a namespace only, so a rule
// deleted once does not come back. Without it, a packet the data plane
// passes to the kernel from a tenant's AC is routed in the main table.
//
// Vinbero adds the rule only where a family has no l3mdev rule at any
// priority, at l3mdevRulePriority. It never removes a rule, and it does not
// touch, move or put back any other rule.

// l3mdevRulePriority is where the l3mdev rule is added: after the local
// table (0) and well before main (32766), the kernel's own choice.
const l3mdevRulePriority = 1000

// l3mdevFamilies are the families the rule is kept for, with their names in
// the log.
var l3mdevFamilies = []struct {
	family int
	name   string
}{{unix.AF_INET, "ipv4"}, {unix.AF_INET6, "ipv6"}}

// fibRule is one ip rule, as the kernel dumps it. The netlink library's
// RuleList leaves out the action and FRA_L3MDEV (an l3mdev rule reads back
// as a rule with table 0), so the dump is parsed here.
type fibRule struct {
	pref     int
	action   uint8 // FR_ACT_*
	table    uint32
	l3mdev   bool
	invert   bool
	src, dst *net.IPNet
	iif, oif string
	tos      uint8
	mark     uint32
	mask     *uint32
	gotoPref uint32
	// uid is the uid range selector, [start, end].
	uid *[2]uint32
	// extra are the rule's other selectors (ip proto, ports, tunnel id,
	// suppressors, dscp, flow label, or one newer than this code), in
	// ip-rule style where this code knows the attribute.
	extra []string
}

// plainL3mdev reports whether the rule is the l3mdev rule the kernel adds:
// it sends every lookup on a VRF device or its slave to the VRF's table.
// An l3mdev rule with a selector, `not`, or another action covers less.
func (r fibRule) plainL3mdev() bool {
	return r.l3mdev && r.action == unix.FR_ACT_TO_TBL && !r.invert && r.src == nil && r.dst == nil &&
		r.iif == "" && r.oif == "" && r.tos == 0 && r.mark == 0 && r.mask == nil && r.uid == nil && len(r.extra) == 0
}

// listRules dumps the family's ip rules.
func listRules(family int) ([]fibRule, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
	msg := nl.NewRtMsg()
	msg.Family = uint8(family)
	req.AddData(msg)
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
	if err != nil {
		return nil, err
	}
	rules := make([]fibRule, 0, len(msgs))
	for _, m := range msgs {
		if len(m) < unix.SizeofRtMsg {
			continue
		}
		hdr := nl.DeserializeRtMsg(m) // fib_rule_hdr: Type is the action
		if int(hdr.Family) != family {
			continue
		}
		attrs, err := nl.ParseRouteAttr(m[unix.SizeofRtMsg:])
		if err != nil {
			return nil, err
		}
		r := fibRule{action: hdr.Type, table: uint32(hdr.Table), tos: hdr.Tos, invert: hdr.Flags&netlink.FibRuleInvert != 0}
		for _, a := range attrs {
			r.setAttr(a, hdr)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func (r *fibRule) setAttr(a syscall.NetlinkRouteAttr, hdr *nl.RtMsg) {
	u32 := func() uint32 {
		if len(a.Value) < 4 {
			return 0
		}
		return binary.NativeEndian.Uint32(a.Value)
	}
	prefix := func(bits uint8) *net.IPNet {
		return &net.IPNet{IP: net.IP(a.Value), Mask: net.CIDRMask(int(bits), 8*len(a.Value))}
	}
	switch a.Attr.Type {
	case nl.FRA_PRIORITY:
		r.pref = int(u32())
	case nl.FRA_TABLE:
		r.table = u32()
	case nl.FRA_L3MDEV:
		r.l3mdev = len(a.Value) > 0 && a.Value[0] != 0
	case nl.FRA_SRC:
		r.src = prefix(hdr.Src_len)
	case nl.FRA_DST:
		r.dst = prefix(hdr.Dst_len)
	case nl.FRA_IIFNAME:
		r.iif = strings.TrimRight(string(a.Value), "\x00")
	case nl.FRA_OIFNAME:
		r.oif = strings.TrimRight(string(a.Value), "\x00")
	case nl.FRA_FWMARK:
		r.mark = u32()
	case nl.FRA_FWMASK:
		m := u32()
		r.mask = &m
	case nl.FRA_GOTO:
		r.gotoPref = u32()
	case nl.FRA_UID_RANGE:
		if len(a.Value) >= 8 {
			r.uid = &[2]uint32{binary.NativeEndian.Uint32(a.Value), binary.NativeEndian.Uint32(a.Value[4:])}
		}
	case nl.FRA_SUPPRESS_PREFIXLEN, nl.FRA_SUPPRESS_IFGROUP:
		// The kernel dumps these on every rule, with -1 when unset.
		if v := u32(); v != math.MaxUint32 {
			r.extra = append(r.extra, fmt.Sprintf("%s %d", suppressName[a.Attr.Type], v))
		}
	case nl.FRA_PROTOCOL, nl.FRA_FLOW, nl.FRA_PAD, nl.FRA_UNSPEC:
		// Who added the rule, a realm, padding: not selectors.
	default:
		// ip proto, ports, tunnel id, and any selector this code does not
		// know (dscp, flow label, a newer one). Taking it as a selector
		// keeps the plain-rule check from passing a partial rule.
		if full, ok := fullMask[a.Attr.Type]; !ok || !bytes.Equal(a.Value, full) {
			r.extra = append(r.extra, extraSelector(a))
		}
	}
}

// addL3mdevRule adds the family's l3mdev rule at l3mdevRulePriority. The
// message is built from the raw nl helpers because the netlink library's
// Rule cannot express FRA_L3MDEV: RuleAdd with a plain priority/table rule
// installs a `lookup <n>` rule that does not consult the packet's VRF table
// (and the AF_INET6 variant is rejected with EINVAL).
func addL3mdevRule(family int) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	msg := nl.NewRtMsg() // layout-compatible with fib_rule_hdr (Type = action)
	msg.Family = uint8(family)
	msg.Table = 0                 // l3mdev rules carry no fixed table
	msg.Type = unix.FR_ACT_TO_TBL // resolved through the packet's l3mdev at lookup time
	msg.Protocol = 0
	msg.Scope = 0
	req.AddData(msg)
	req.AddData(nl.NewRtAttr(nl.FRA_L3MDEV, []byte{1}))
	req.AddData(nl.NewRtAttr(nl.FRA_PRIORITY, nl.Uint32Attr(l3mdevRulePriority)))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// ensureL3mdevRule adds the l3mdev rule to each family that has none, and
// logs what it added and why (reason). A family the host does not have (IPv6
// on a host booted with ipv6.disable=1) is skipped with one log line: the
// rule is kept for the other family, and the VRF is still usable there.
func (m *ResourceManager) ensureL3mdevRule(reason string) error {
	for _, f := range l3mdevFamilies {
		if err := m.ensureL3mdevRuleFamily(f.family, f.name, reason); err != nil {
			return err
		}
	}
	return nil
}

// ensureL3mdevRuleFamily is ensureL3mdevRule for one family.
func (m *ResourceManager) ensureL3mdevRuleFamily(family int, name, reason string) error {
	rules, err := m.cachedListRules(family)
	if err != nil {
		if m.skipMissingFamily(family, name, err) {
			return nil
		}
		return fmt.Errorf("list %s rules: %w", name, err)
	}
	added, err := m.addL3mdevRuleIfMissing(family, name, rules, reason)
	if err != nil {
		if m.skipMissingFamily(family, name, err) {
			return nil
		}
		return err
	}
	if added {
		m.invalidateRuleCache(family)
	}
	return nil
}

// skipMissingFamily reports whether err says the host has no IPv6, which is
// not a failure of the caller: ipv6.disable=1 registers no IPv6 rule
// handlers, and rtnetlink answers EAFNOSUPPORT or EOPNOTSUPP. It logs that
// once.
func (m *ResourceManager) skipMissingFamily(family int, name string, err error) bool {
	if family != unix.AF_INET6 || !(errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)) {
		return false
	}
	if m.warnL3mdevOnce("no ipv6 family") {
		m.logger.Info("IPv6 is not available on this host; the l3mdev rule is kept for IPv4 only",
			zap.String("family", name), zap.Error(err))
	}
	return true
}

// addL3mdevRuleIfMissing adds the family's l3mdev rule when rules (the
// family's dump) hold none, logs it, and reports whether a rule was added.
func (m *ResourceManager) addL3mdevRuleIfMissing(family int, name string, rules []fibRule, reason string) (bool, error) {
	if slices.ContainsFunc(rules, fibRule.plainL3mdev) {
		return false, nil
	}
	if err := addL3mdevRule(family); err != nil {
		return false, fmt.Errorf("add the %s l3mdev rule: %w", name, err)
	}
	m.logger.Info("Added the l3mdev ip rule: the namespace had none, and without it the kernel routes "+
		"a packet from a VRF's AC in the main table. To keep it out, set enable_l3mdev_rule: false on the VRFs in reason",
		zap.String("family", name), zap.Int("pref", l3mdevRulePriority), zap.String("reason", reason))
	return true, nil
}

type ruleWatchSocket struct {
	fd      int
	cleanup runtime.Cleanup
}

type l3mdevRuleCache struct {
	sock     *ruleWatchSocket
	nsDev    uint64
	nsIno    uint64
	byFamily map[int][]fibRule
	// listFn overrides listRules in tests.
	listFn func(int) ([]fibRule, error)
}

func currentNetNSID() (uint64, uint64, bool) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
		return 0, 0, false
	}
	return uint64(st.Dev), st.Ino, true
}

func openRuleWatchSocket() (*ruleWatchSocket, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: (1 << (unix.RTNLGRP_IPV4_RULE - 1)) | (1 << (unix.RTNLGRP_IPV6_RULE - 1)),
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	s := &ruleWatchSocket{fd: fd}
	s.cleanup = runtime.AddCleanup(s, func(rawFD int) { _ = unix.Close(rawFD) }, fd)
	return s, nil
}

func (c *l3mdevRuleCache) closeLocked() {
	if c.sock != nil {
		c.sock.cleanup.Stop()
		if c.sock.fd >= 0 {
			_ = unix.Close(c.sock.fd)
			c.sock.fd = -1
		}
		c.sock = nil
	}
	clear(c.byFamily)
}

func (c *l3mdevRuleCache) drainLocked() {
	if c.sock == nil || c.sock.fd < 0 {
		clear(c.byFamily)
		return
	}
	var buf [4096]byte
	for {
		n, _, err := unix.Recvfrom(c.sock.fd, buf[:], unix.MSG_DONTWAIT)
		if n > 0 {
			c.invalidateFromNetlinkLocked(buf[:n])
			continue
		}
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return
		}
		if err == unix.ENOBUFS {
			// Clear the cache and keep draining until EAGAIN so the kernel
			// clears socket congestion and no pre-dump messages linger.
			clear(c.byFamily)
			continue
		}
		clear(c.byFamily)
		return
	}
}

func (c *l3mdevRuleCache) invalidateFromNetlinkLocked(raw []byte) {
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil || len(msgs) == 0 {
		clear(c.byFamily)
		return
	}
	for _, msg := range msgs {
		if len(msg.Data) < unix.SizeofRtMsg {
			clear(c.byFamily)
			return
		}
		delete(c.byFamily, int(msg.Data[0]))
	}
}

func (m *ResourceManager) cachedListRules(family int) ([]fibRule, error) {
	m.ruleCacheMu.Lock()
	defer m.ruleCacheMu.Unlock()
	if m.ruleCache == nil {
		m.ruleCache = &l3mdevRuleCache{byFamily: map[int][]fibRule{}}
	}
	c := m.ruleCache
	listFn := c.listFn
	if listFn == nil {
		listFn = listRules
	}
	dev, ino, ok := currentNetNSID()
	if !ok {
		return listFn(family)
	}
	if c.sock == nil || c.nsDev != dev || c.nsIno != ino {
		c.closeLocked()
		sock, err := openRuleWatchSocket()
		if err != nil {
			return listFn(family)
		}
		c.sock, c.nsDev, c.nsIno = sock, dev, ino
	} else {
		c.drainLocked()
	}
	if rules, hit := c.byFamily[family]; hit {
		return slices.Clone(rules), nil
	}
	rules, err := listFn(family)
	if err != nil {
		return nil, err
	}
	c.byFamily[family] = slices.Clone(rules)
	return rules, nil
}

func (m *ResourceManager) invalidateRuleCache(family int) {
	m.ruleCacheMu.Lock()
	defer m.ruleCacheMu.Unlock()
	if m.ruleCache != nil {
		delete(m.ruleCache.byFamily, family)
	}
}

// KeepL3mdevRule keeps the l3mdev rule for the VRFs whose ACs the kernel may
// route packets from. vrf.Manager calls it on every reconcile (at start and
// after each AC and policy change).
//
//   - need are the VRFs with a kernel device that set enable_l3mdev_rule to
//     true, or leave it unset and have an AC: a family without the plain
//     l3mdev rule gets one.
//   - optedOut are the VRFs with a device and an AC that set it to false:
//     each is warned about once.
//   - tables maps the AC interfaces and VRF devices of the VRFs with an AC
//     to their VRF's table. An ip rule before the l3mdev rule that can take
//     a packet from those ACs to another table is warned about once, by
//     name; Vinbero does not change it.
//
// Each family is handled on its own. A failure is logged once per family
// and step; the reconcile goes on.
func (m *ResourceManager) KeepL3mdevRule(need, optedOut []string, tables map[string][]uint32) {
	for _, name := range optedOut {
		if m.warnL3mdevOnce("opt-out " + name) {
			m.logger.Warn("A VRF with ACs opts out of the l3mdev ip rule (enable_l3mdev_rule: false): Vinbero does not add "+
				"the rule for it. Without an l3mdev rule, the kernel routes a packet from its ACs in the main table",
				zap.String("vrf", name))
		}
	}
	if len(need) == 0 && len(optedOut) == 0 {
		return
	}
	for _, f := range l3mdevFamilies {
		m.keepL3mdevRuleFamily(f.family, f.name, need, tables)
	}
}

func (m *ResourceManager) keepL3mdevRuleFamily(family int, name string, need []string, tables map[string][]uint32) {
	rules, err := m.cachedListRules(family)
	if err != nil {
		m.warnL3mdevFailure(name, "list", err)
		return
	}
	if len(need) > 0 {
		added, err := m.addL3mdevRuleIfMissing(family, name, rules, "VRFs that need it: "+strings.Join(need, ", "))
		if err != nil {
			m.warnL3mdevFailure(name, "add", err)
			return
		}
		if added {
			m.invalidateRuleCache(family)
			if rules, err = m.cachedListRules(family); err != nil {
				m.warnL3mdevFailure(name, "list", err)
				return
			}
		}
	}
	m.warnRulesBeforeL3mdev(name, rules, tables)
}

func (m *ResourceManager) warnL3mdevFailure(family, step string, err error) {
	if m.warnL3mdevOnce("failed " + step + " " + family) {
		m.logger.Warn("Could not keep the l3mdev ip rule", zap.String("family", family), zap.String("step", step), zap.Error(err))
	}
}

// warnRulesBeforeL3mdev warns about each rule the kernel reads before the
// family's first l3mdev rule that can take a packet from a tenant's AC to
// another table. rules are the family's dump, in the order the kernel reads
// them (rules of the same pref included). A family without the plain l3mdev
// rule has nothing to warn about here: its VRFs are warned about by name.
func (m *ResourceManager) warnRulesBeforeL3mdev(family string, rules []fibRule, tables map[string][]uint32) {
	if len(tables) == 0 {
		return
	}
	first := slices.IndexFunc(rules, fibRule.plainL3mdev)
	if first < 0 {
		return
	}
	for _, r := range rules[:first] {
		if !r.takesTenantPacket(tables) {
			continue
		}
		desc := r.String()
		if m.warnL3mdevOnce(family + " " + desc) {
			m.logger.Warn("An ip rule before the l3mdev rule can take a packet from a VRF's AC to another table: "+
				"the kernel routes such a packet by this rule, not in the VRF's table. Vinbero does not change it",
				zap.String("family", family), zap.String("rule", desc))
		}
	}
}

// takesTenantPacket reports whether the rule can send a packet from a
// tenant's AC to a table other than the VRF's. tables maps the tenant ACs
// and VRF devices to their VRFs' tables (an interface with VLAN ACs in
// several VRFs has several). It cannot when it sends the lookup to no table
// (a blackhole, unreachable, prohibit or nop rule), to the local table, or
// (an l3mdev rule) to the VRF's own; when it matches an output device or
// only uids other than 0 (a forwarded packet's lookup carries uid 0); or when
// it matches an input device that is not in tables, or one whose only table
// it looks up. An inverted rule (`not`) matches what its selectors do not,
// so it counts whatever they are.
func (r fibRule) takesTenantPacket(tables map[string][]uint32) bool {
	switch r.action {
	case unix.FR_ACT_TO_TBL:
		if r.table == unix.RT_TABLE_LOCAL || r.l3mdev {
			return false
		}
	case unix.FR_ACT_GOTO:
	default:
		return false
	}
	if r.invert {
		return true
	}
	if r.oif != "" {
		return false
	}
	// A forwarded packet's lookup carries uid 0 of the netns.
	if r.uid != nil && r.uid[0] > 0 {
		return false
	}
	if r.iif == "" {
		return true
	}
	own, tenant := tables[r.iif]
	return tenant && !(r.action == unix.FR_ACT_TO_TBL && len(own) == 1 && r.table == own[0])
}

// String names the rule the way `ip rule` prints it.
func (r fibRule) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "pref %d", r.pref)
	if r.invert {
		b.WriteString(" not")
	}
	from := "all"
	if r.src != nil {
		from = r.src.String()
	}
	fmt.Fprintf(&b, " from %s", from)
	if r.dst != nil {
		fmt.Fprintf(&b, " to %s", r.dst)
	}
	if r.tos != 0 {
		fmt.Fprintf(&b, " tos %#x", r.tos)
	}
	if r.mark != 0 || r.mask != nil {
		fmt.Fprintf(&b, " fwmark %#x", r.mark)
		if r.mask != nil {
			fmt.Fprintf(&b, "/%#x", *r.mask)
		}
	}
	if r.iif != "" {
		fmt.Fprintf(&b, " iif %s", r.iif)
	}
	if r.oif != "" {
		fmt.Fprintf(&b, " oif %s", r.oif)
	}
	if r.uid != nil {
		fmt.Fprintf(&b, " uidrange %d-%d", r.uid[0], r.uid[1])
	}
	for _, e := range r.extra {
		b.WriteString(" " + e)
	}
	if r.action == unix.FR_ACT_GOTO {
		fmt.Fprintf(&b, " goto %d", r.gotoPref)
		return b.String()
	}
	switch r.table {
	case unix.RT_TABLE_MAIN:
		b.WriteString(" lookup main")
	case unix.RT_TABLE_DEFAULT:
		b.WriteString(" lookup default")
	default:
		fmt.Fprintf(&b, " lookup %d", r.table)
	}
	return b.String()
}

// warnL3mdevOnce reports whether key has not been warned about yet, and
// marks it.
func (m *ResourceManager) warnL3mdevOnce(key string) bool {
	m.l3mdevMu.Lock()
	defer m.l3mdevMu.Unlock()
	if m.l3mdevWarned == nil {
		m.l3mdevWarned = map[string]bool{}
	}
	if m.l3mdevWarned[key] {
		return false
	}
	m.l3mdevWarned[key] = true
	return true
}

var suppressName = map[uint16]string{
	nl.FRA_SUPPRESS_PREFIXLEN: "suppress_prefixlength",
	nl.FRA_SUPPRESS_IFGROUP:   "suppress_ifgroup",
}

// FRA_DSCP and the match masks, newer than the nl and unix constants.
const (
	fraDSCP      = 25
	fraSportMask = 28
	fraDportMask = 29
	fraDSCPMask  = 30
)

// fullMask is the value of each mask attribute that leaves its selector
// whole: the kernel dumps it beside the selector, and ip rule omits it.
var fullMask = map[uint16][]byte{
	fraSportMask: {0xff, 0xff},
	fraDportMask: {0xff, 0xff},
	fraDSCPMask:  {0x3f},
}

// extraSelector names a selector attribute that fibRule has no field for,
// ip-rule style where this code knows it and by number and value otherwise,
// so that two rules differing only in it get different names.
func extraSelector(a syscall.NetlinkRouteAttr) string {
	v := a.Value
	switch {
	case a.Attr.Type == nl.FRA_IP_PROTO && len(v) >= 1:
		return fmt.Sprintf("ipproto %d", v[0])
	case (a.Attr.Type == nl.FRA_SPORT_RANGE || a.Attr.Type == nl.FRA_DPORT_RANGE) && len(v) >= 4:
		name := map[uint16]string{nl.FRA_SPORT_RANGE: "sport", nl.FRA_DPORT_RANGE: "dport"}[a.Attr.Type]
		return fmt.Sprintf("%s %d-%d", name, binary.NativeEndian.Uint16(v), binary.NativeEndian.Uint16(v[2:]))
	case a.Attr.Type == nl.FRA_TUN_ID && len(v) >= 8:
		return fmt.Sprintf("tun_id %d", binary.BigEndian.Uint64(v))
	case a.Attr.Type == fraDSCP && len(v) >= 1:
		return fmt.Sprintf("dscp %d", v[0])
	}
	return fmt.Sprintf("attr%d %x", a.Attr.Type, v)
}
