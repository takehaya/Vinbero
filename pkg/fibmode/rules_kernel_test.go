package fibmode

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// RulesNotPlain finds the rules a new namespace starts with plain, and says
// which rule is not once one selects by input device or source.
func TestRulesNotPlainKernel(t *testing.T) {
	inNewNetns(t)
	why, err := RulesNotPlain(unix.AF_INET6)
	if err != nil || why != "" {
		t.Fatalf("the rules of a new namespace: %q, %v; want plain", why, err)
	}
	for _, rule := range [][]string{
		{"-6", "rule", "add", "pref", "100", "iif", "lo", "lookup", "main"},
		{"-6", "rule", "add", "pref", "101", "from", "2001:db8::/64", "lookup", "main"},
	} {
		ip(t, rule...)
		why, err := RulesNotPlain(unix.AF_INET6)
		if err != nil || !strings.Contains(why, "ip rule "+rule[4]) {
			t.Errorf("after ip %v: %q, %v; want rule %s named", rule, why, err, rule[4])
		}
		ip(t, append([]string{"-6", "rule", "del"}, rule[3:]...)...)
	}
	if why, err := RulesNotPlain(unix.AF_INET); err != nil || why != "" {
		t.Errorf("the IPv4 rules, which the IPv6 ones do not change: %q, %v; want plain", why, err)
	}
}
