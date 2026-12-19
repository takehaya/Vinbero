package cni

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A link the kernel does not have is recognized however the netlink call
// wraps it, because teardown treats it as already gone.
func TestIsNotFound(t *testing.T) {
	// LinkNotFoundError embeds an unexported field, so its zero value is the
	// only one this package can build: errors.As only needs its type.
	lnf := netlink.LinkNotFoundError{}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"link not found", lnf, true},
		{"wrapped link not found", fmt.Errorf("delete vb0: %w", lnf), true},
		{"a plain error", errors.New("operation not permitted"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNotFound(tc.err); got != tc.want {
				t.Errorf("isNotFound(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// The host route is the pod's /32 in the VRF table as a static link-scope
// route on the host veth, with no gateway: the permanent neighbour entry
// resolves the pod's MAC.
func TestHostRoute(t *testing.T) {
	link := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: 42}}
	h := HostConfig{Veth: "vb1", VRF: "tenant-a", TableID: 100, PodIP: netip.MustParseAddr("10.1.2.3")}
	r := hostRoute(link, h)
	if r.LinkIndex != 42 {
		t.Errorf("LinkIndex = %d, want the veth's 42", r.LinkIndex)
	}
	if r.Dst == nil || r.Dst.String() != "10.1.2.3/32" {
		t.Errorf("Dst = %v, want 10.1.2.3/32", r.Dst)
	}
	if r.Table != 100 {
		t.Errorf("Table = %d, want the VRF table 100", r.Table)
	}
	if r.Protocol != unix.RTPROT_STATIC {
		t.Errorf("Protocol = %d, want RTPROT_STATIC", r.Protocol)
	}
	if r.Scope != netlink.SCOPE_LINK {
		t.Errorf("Scope = %d, want SCOPE_LINK", r.Scope)
	}
	if r.Gw != nil {
		t.Errorf("Gw = %v, want none (the neighbour entry resolves the pod)", r.Gw)
	}
}

// A bridge-domain bridge is L2 only. Each setting below closes one path from
// a pod port through the bridge into the host's IP stack; none of them
// touches the bridged data path. The MPLS input setting is optional because
// the kernel module may not be built in.
func TestBridgeHardeningSettings(t *testing.T) {
	settings := make(map[string]sysctlSetting)
	for _, s := range bridgeHardening() {
		if _, dup := settings[s.path]; dup {
			t.Errorf("setting %s appears twice", s.path)
		}
		if s.why == "" {
			t.Errorf("setting %s has no reason", s.path)
		}
		settings[s.path] = s
	}
	for _, want := range []struct {
		path     string
		val      string
		optional bool
	}{
		{"/proc/sys/net/ipv6/conf/%s/disable_ipv6", "1", false},
		{"/proc/sys/net/ipv4/conf/%s/forwarding", "0", false},
		{"/proc/sys/net/ipv4/conf/%s/rp_filter", "1", false},
		{"/proc/sys/net/ipv4/conf/%s/arp_ignore", "8", false},
		{"/proc/sys/net/ipv4/conf/%s/accept_local", "0", false},
		{"/proc/sys/net/ipv4/conf/%s/route_localnet", "0", false},
		{"/proc/sys/net/ipv4/conf/%s/proxy_arp", "0", false},
		{"/proc/sys/net/mpls/conf/%s/input", "0", true},
	} {
		got, ok := settings[want.path]
		if !ok {
			t.Errorf("missing hardening setting %s", want.path)
			continue
		}
		if got.val != want.val {
			t.Errorf("%s = %q, want %q", want.path, got.val, want.val)
		}
		if got.optional != want.optional {
			t.Errorf("%s optional = %v, want %v", want.path, got.optional, want.optional)
		}
	}
	if len(settings) != 8 {
		t.Errorf("%d hardening settings, want 8", len(settings))
	}
}

func TestReadSysctl(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "value")
	if err := os.WriteFile(p, []byte(" 8 \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSysctl(p)
	if err != nil || got != "8" {
		t.Errorf("readSysctl = %q, %v; want 8", got, err)
	}
	if _, err := readSysctl(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("readSysctl of a missing file = %v", err)
	}
}
