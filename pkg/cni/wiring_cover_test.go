package cni

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
)

// NewPlugin wires the kernel, the IPAM plugin binary, the RPC client and the
// store: none of them may be nil, or the first pod would panic instead of
// reporting an error.
func TestNewPluginWiresDependencies(t *testing.T) {
	p := NewPlugin()
	if p.Net == nil || p.IPAM == nil || p.Daemon == nil || p.Store == nil {
		t.Fatalf("NewPlugin = %+v: a dependency is nil", p)
	}
	if d := p.Daemon("http://127.0.0.1:1"); d == nil {
		t.Error("Daemon constructor returned nil")
	}
	if s := p.Store("/var/lib/vinbero/cni"); s == nil || s.Dir != "/var/lib/vinbero/cni" {
		t.Errorf("Store constructor = %+v", s)
	}
}

// CHECK reports what does not match the attachment: another VRF or table, a
// failed IPAM check, a missing pod address or host route, a missing data
// plane attachment, or no record at all.
func TestCheckReportsInconsistencies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(p *Plugin, r *recorder, host string) *skel.CmdArgs
		args    *skel.CmdArgs
		want    string
	}{
		{
			name: "no record",
			args: testArgs("other", "tenant-a", 100, ""),
			want: "no attachment recorded",
		},
		{
			name: "another vrf",
			args: testArgs("c1", "tenant-b", 100, ""),
			want: "attachment is in vrf tenant-a table 100",
		},
		{
			name: "another table",
			args: testArgs("c1", "tenant-a", 200, ""),
			want: "network configuration says vrf tenant-a table 200",
		},
		{
			name: "invalid configuration",
			args: testArgs("c1", "tenant-a", 0, ""),
			want: "tableId",
		},
		{
			name: "ipam reports a lost lease",
			prepare: func(p *Plugin, r *recorder, _ string) *skel.CmdArgs {
				p.IPAM = fakeIPAM{r: r, ip: "10.100.1.5/24", checkErr: errors.New("lease lost")}
				return testArgs("c1", "tenant-a", 100, "")
			},
			want: "ipam host-local: lease lost",
		},
		{
			name: "pod address missing",
			prepare: func(_ *Plugin, r *recorder, _ string) *skel.CmdArgs {
				r.fail = "check-pod"
				return testArgs("c1", "tenant-a", 100, "")
			},
			want: "injected failure: check-pod",
		},
		{
			name: "host route missing",
			prepare: func(_ *Plugin, r *recorder, _ string) *skel.CmdArgs {
				r.fail = "check-host"
				return testArgs("c1", "tenant-a", 100, "")
			},
			want: "injected failure: check-host",
		},
		{
			name: "device list fails",
			prepare: func(_ *Plugin, r *recorder, _ string) *skel.CmdArgs {
				r.fail = "rpc device-list"
				return testArgs("c1", "tenant-a", 100, "")
			},
			want: "injected failure: rpc device-list",
		},
		{
			name: "not attached to the data plane",
			prepare: func(p *Plugin, r *recorder, host string) *skel.CmdArgs {
				d := p.Daemon("").(*fakeDaemon)
				r.locked(func() { d.attached[host] = false })
				return testArgs("c1", "tenant-a", 100, "")
			},
			want: "is not attached",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, _ := newTestPlugin(t, "10.100.1.5/24")
			if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err != nil {
				t.Fatal(err)
			}
			host, _ := vethNames("c1", "net1")
			args := tc.args
			if tc.prepare != nil {
				args = tc.prepare(p, r, host)
			}
			err := p.Check(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Check = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

// A failure at any step of ADD undoes the attachment: the record goes, and
// the veth and the address are released once they were made.
func TestAddRollbackEachStep(t *testing.T) {
	const binding = `,"rd":"65000:100","rts":[{"family":"vpnv4","rt":"65000:100"}],"locator":"LOC1"`
	for _, step := range []string{
		"veth ",
		"pod-txcsum-off ",
		"pod ",
		"rpc vrf-create",
		"rpc vrf-bgp-bind",
		"enslave ",
		"rpc ac-add",
		"rpc device-attach",
		"route-add",
	} {
		t.Run(step, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			r.fail = step
			_, err := p.Add(testArgs("c1", "tenant-a", 100, binding))
			if err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("ADD with %q failing = %v", step, err)
			}
			host, _ := vethNames("c1", "net1")
			if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
				t.Error("record left after a cleaned-up ADD")
			}
			if !slices.Contains(r.calls, "ipam-del host-local") {
				t.Errorf("address not released: %v", r.calls)
			}
			if slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "veth ") }) &&
				!slices.Contains(r.calls, "veth-del "+host) {
				t.Errorf("veth created but not deleted: %v", r.calls)
			}
			if slices.Contains(r.calls, "rpc ac-add tenant-a "+host) &&
				!slices.Contains(r.calls, "rpc ac-remove tenant-a "+host) {
				t.Errorf("AC added but not removed: %v", r.calls)
			}
		})
	}
}

// fixedIPAM returns a scripted IPAM result.
type fixedIPAM struct {
	r      *recorder
	res    *current.Result
	addErr error
}

func (f fixedIPAM) Add(context.Context, string, []byte) (*current.Result, error) {
	if f.addErr != nil {
		return nil, f.addErr
	}
	return f.res, nil
}

func (f fixedIPAM) Del(_ context.Context, typ string, _ []byte, _ Owner) error {
	f.r.locked(func() { f.r.calls = append(f.r.calls, "ipam-del "+typ) })
	return nil
}

func (f fixedIPAM) Check(context.Context, string, []byte) error { return nil }

func resultWithIPs(cidrs ...string) *current.Result {
	res := &current.Result{}
	for _, c := range cidrs {
		ip, ipn, _ := net.ParseCIDR(c)
		ipn.IP = ip
		res.IPs = append(res.IPs, &current.IPConfig{Address: *ipn})
	}
	return res
}

// An IPAM result the plugin cannot use fails the ADD and releases the lease
// IPAM just handed out.
func TestAddReleasesTheLeaseOnABadIPAMResult(t *testing.T) {
	_, defaultRoute, _ := net.ParseCIDR("0.0.0.0/0")
	badResult := resultWithIPs("10.1.2.3/16")
	badResult.Routes = []*types.Route{routeTo(*defaultRoute)}
	for _, tc := range []struct {
		name    string
		res     *current.Result
		addErr  error
		want    string
		wantDel bool
	}{
		{"no address", resultWithIPs(), nil, "no IPv4 address", true},
		{"IPv6 only", resultWithIPs("fd00::1/64"), nil, "only IPv4", true},
		{"two addresses", resultWithIPs("10.0.0.1/24", "10.0.0.2/24"), nil, "more than one IPv4", true},
		{"default route", badResult, nil, "default route", true},
		{"IPAM ADD fails", nil, errors.New("pool exhausted"), "ipam host-local: pool exhausted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			p.IPAM = fixedIPAM{r: r, res: tc.res, addErr: tc.addErr}
			_, err := p.Add(testArgs("c1", "tenant-a", 100, ""))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ADD = %v, want error containing %q", err, tc.want)
			}
			del := slices.Contains(r.calls, "ipam-del host-local")
			if del != tc.wantDel {
				t.Errorf("IPAM DEL called = %v, want %v (calls %v)", del, tc.wantDel, r.calls)
			}
			if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
				t.Error("record left after a failed IPAM result")
			}
		})
	}
}

// CHECK of an L2 attachment reports a bridge domain, lease, pod address,
// hardening, bridge membership, circuit or data-plane attachment that does
// not match.
func TestCheckL2ReportsInconsistencies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(p *Plugin, r *recorder, host string)
		want    string
	}{
		{
			name:    "bridge domain gone",
			prepare: func(_ *Plugin, r *recorder, _ string) { r.fail = "rpc bd-verify" },
			want:    "injected failure: rpc bd-verify",
		},
		{
			name: "ipam reports a lost lease",
			prepare: func(p *Plugin, r *recorder, _ string) {
				p.IPAM = fakeIPAM{r: r, ip: "10.200.1.5/24", checkErr: errors.New("lease lost")}
			},
			want: "ipam host-local: lease lost",
		},
		{
			name:    "pod address missing",
			prepare: func(_ *Plugin, r *recorder, _ string) { r.fail = "check-pod-l2" },
			want:    "injected failure: check-pod-l2",
		},
		{
			name:    "bridge hardening changed",
			prepare: func(_ *Plugin, r *recorder, _ string) { r.fail = "check-harden" },
			want:    "injected failure: check-harden",
		},
		{
			name:    "host veth not a bridge member",
			prepare: func(_ *Plugin, r *recorder, _ string) { r.fail = "check-l2host" },
			want:    "injected failure: check-l2host",
		},
		{
			name: "circuit gone",
			prepare: func(p *Plugin, r *recorder, host string) {
				d := p.Daemon("").(*fakeDaemon)
				r.locked(func() { delete(d.circuits, host) })
			},
			want: "has no bridge-domain circuit",
		},
		{
			name:    "circuit list fails",
			prepare: func(_ *Plugin, r *recorder, _ string) { r.fail = "rpc hl2-list" },
			want:    "injected failure: rpc hl2-list",
		},
		{
			name: "not attached to the data plane",
			prepare: func(p *Plugin, r *recorder, host string) {
				d := p.Daemon("").(*fakeDaemon)
				r.locked(func() { d.attached[host] = false })
			},
			want: "is not attached",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, _ := newTestPlugin(t, "10.200.1.5/24")
			args := testArgsL2("c1", "")
			if _, err := p.Add(args); err != nil {
				t.Fatal(err)
			}
			host, _ := vethNames("c1", "net1")
			tc.prepare(p, r, host)
			err := p.Check(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Check = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

// attachDetachFails refuses the device attach (so ADD fails) and the detach
// (so its teardown fails too).
type attachDetachFails struct{ *fakeDaemon }

func (attachDetachFails) AttachDevice(context.Context, string, string) error {
	return errors.New("attach refused")
}

func (attachDetachFails) DetachDevice(context.Context, string) error {
	return errors.New("detach refused")
}

// When the cleanup after a failed ADD also fails, the ADD's error carries it;
// a cleanup that succeeds does not change the error.
func TestAddReportsCleanupFailure(t *testing.T) {
	t.Run("cleanup fails", func(t *testing.T) {
		p, _, _ := newTestPlugin(t, "10.100.1.5/24")
		d := p.Daemon("").(*fakeDaemon)
		p.Daemon = func(string) Daemon { return attachDetachFails{d} }
		_, err := p.Add(testArgs("c1", "tenant-a", 100, ""))
		if err == nil {
			t.Fatal("ADD succeeded although the attach was refused")
		}
		if !strings.Contains(err.Error(), "attach refused") || !strings.Contains(err.Error(), "cleanup: detach refused") {
			t.Errorf("ADD = %v, want the original error and the cleanup error", err)
		}
	})

	t.Run("cleanup succeeds", func(t *testing.T) {
		p, r, _ := newTestPlugin(t, "10.100.1.5/24")
		r.fail = "rpc device-attach"
		_, err := p.Add(testArgs("c1", "tenant-a", 100, ""))
		if err == nil || !strings.Contains(err.Error(), "injected failure: rpc device-attach") {
			t.Fatalf("ADD = %v", err)
		}
		if strings.Contains(err.Error(), "cleanup:") {
			t.Errorf("ADD = %v, want no cleanup note after a successful teardown", err)
		}
	})
}
