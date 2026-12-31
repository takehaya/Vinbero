package cli

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/urfave/cli/v2"
)

// A behavior is conventionally written in hex (RFC 8986 numbers them that
// way), so reading 0x0013 as decimal 13 would claim a different one.
func TestParseBehaviorFlags(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []uint32
	}{
		{name: "empty", in: nil},
		{name: "decimal", in: []string{"19"}, want: []uint32{19}},
		{name: "hex", in: []string{"0x0013"}, want: []uint32{0x13}},
		{name: "uppercase hex", in: []string{"0X800A"}, want: []uint32{0x800A}},
		{name: "mixed", in: []string{"0x8001", "32770"}, want: []uint32{0x8001, 0x8002}},
		{name: "whitespace", in: []string{" 0x8001 "}, want: []uint32{0x8001}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseBehaviorFlags(tt.in)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("got %v, want %v", got, tt.want)
				}
			}
		})
	}
}

// A codepoint is 16 bits; a larger value must be refused rather than
// truncated into someone else's behavior.
func TestParseBehaviorFlagsRejectsBadValues(t *testing.T) {
	for _, in := range []string{"", "nonsense", "0x10000", "70000", "-1"} {
		if _, err := parseBehaviorFlags([]string{in}); err == nil {
			t.Errorf("value %q was accepted", in)
		}
	}
}

// uint is 64 bits on the platforms this runs on, so a slot number wider
// than the request field wraps silently: 4294967328 becomes 32, which would
// pass the daemon's range check and grant a slot the operator never named. The
// flag parser refuses such a number first; the conversion does not rely on it.
func TestSlotFlagsThatDoNotFitAreRefused(t *testing.T) {
	_, err := uintSliceToUint32("endpoint-slot", []uint{math.MaxUint32 + 1})
	if err == nil {
		t.Fatal("a slot number wider than 32 bits was accepted")
	}
	if !strings.Contains(err.Error(), "--endpoint-slot 4294967296 out of range") {
		t.Errorf("err = %v, want the flag and the value named", err)
	}
	got, err := uintSliceToUint32("endpoint-slot", []uint{32, 33})
	if err != nil {
		t.Fatalf("ordinary slots were refused: %v", err)
	}
	if len(got) != 2 || got[0] != 32 || got[1] != 33 {
		t.Fatalf("converted %v, want the slots as given", got)
	}
}

func TestCplaneArtifactFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--name", "test", "--wasm", "missing.wasm", "--native", "mup-composition", "--native-version", "1"},
		{"--name", "test", "--wasm", "missing.wasm", "--native-version", "1"},
		{"--name", "test", "--wasm", "missing.wasm", "--native", ""},
		{"--name", "test", "--wasm", ""},
	} {
		app := cli.NewApp()
		app.Commands = []*cli.Command{cplaneSubcommand()}
		err := app.Run(append([]string{"test", "cplane", "register"}, args...))
		if err == nil || (!strings.Contains(err.Error(), "cannot be combined") && !strings.Contains(err.Error(), "requires a module path")) {
			t.Fatalf("unexpected invalid artifact result: %v", err)
		}
	}
}

type cplaneRegisterCapture struct {
	vinberov1connect.PluginServiceClient
	request *v1.CplanePluginRegisterRequest
}

func (c *cplaneRegisterCapture) CplanePluginRegister(_ context.Context, req *connect.Request[v1.CplanePluginRegisterRequest]) (*connect.Response[v1.CplanePluginRegisterResponse], error) {
	c.request = req.Msg
	return connect.NewResponse(&v1.CplanePluginRegisterResponse{}), nil
}

func TestCplaneDefaultNativeAndExplicitWASM(t *testing.T) {
	module := filepath.Join(t.TempDir(), "plugin.wasm")
	if err := os.WriteFile(module, []byte("module"), 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.wasm")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, backend, id, version, module string
		args                               []string
	}{
		{name: "default", backend: "native"},
		{name: "alias", backend: "native", id: "bgp-observer", args: []string{"--native", "bgp-observer"}},
		{name: "pinned", backend: "native", id: "bgp-observer", version: "1", args: []string{"--native", "bgp-observer", "--native-version", "1"}},
		{name: "version only", backend: "native", version: "1", args: []string{"--native-version", "1"}},
		{name: "wasm", backend: "wasm", module: "module", args: []string{"--wasm", module}},
		{name: "empty wasm stays wasm", backend: "wasm", args: []string{"--wasm", empty}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &cplaneRegisterCapture{}
			app := cli.NewApp()
			app.Commands = []*cli.Command{cplaneSubcommand()}
			app.Metadata = map[string]interface{}{clientsKey: &Clients{Plugin: capture}}
			args := append([]string{"test", "cplane", "register", "--name", "bgp-observer"}, tc.args...)
			if err := app.Run(args); err != nil {
				t.Fatal(err)
			}
			r := capture.request
			if r == nil || r.Backend != tc.backend || r.NativeId != tc.id || r.NativeVersion != tc.version || string(r.Wasm) != tc.module || r.Name != "bgp-observer" {
				t.Fatalf("unexpected registration: %v", r)
			}
		})
	}
}

func TestFormatMemoryPages(t *testing.T) {
	for _, tc := range []struct {
		stat *v1.CplanePluginStat
		want string
	}{
		{&v1.CplanePluginStat{Backend: "native"}, "-"},
		{&v1.CplanePluginStat{Backend: "wasm", MemoryPages: 40, MemoryPeakPages: 250, MemoryMaxPages: 256}, "40/250/256"},
	} {
		if got := formatMemoryPages(tc.stat); got != tc.want {
			t.Errorf("formatMemoryPages(%v) = %q, want %q", tc.stat, got, tc.want)
		}
	}
}

// The register help is the only place an operator learns which capability
// names the daemon accepts, so it must list every one of them and nothing
// the daemon would refuse.
func TestCplaneRegisterHelpListsEveryCapability(t *testing.T) {
	usage := cplaneRegisterCapabilityUsage(t)
	names := capabilityNamesFromHelp(t, usage)

	for _, tc := range []struct {
		desc string
		cap  wasm.Capability
	}{
		{desc: "headend", cap: wasm.CapHeadend},
		{desc: "advertise", cap: wasm.CapAdvertise},
		{desc: "local SID", cap: wasm.CapLocalSID},
		{desc: "MUP", cap: wasm.CapMUP},
		{desc: "EVPN", cap: wasm.CapEVPN},
	} {
		t.Run("lists "+tc.desc, func(t *testing.T) {
			if !slices.Contains(names, string(tc.cap)) {
				t.Fatalf("--capability help does not list %q: %q", tc.cap, usage)
			}
		})
	}
	for _, name := range names {
		t.Run("daemon accepts "+name, func(t *testing.T) {
			if _, err := wasm.ParseCapabilities([]string{name}); err != nil {
				t.Fatalf("--capability help lists %q, which the daemon refuses: %v", name, err)
			}
		})
	}
}

// Capability names are validated by the daemon, not the CLI: a name the
// help now lists must reach the request untouched.
func TestCplaneRegisterPassesCapabilitiesThrough(t *testing.T) {
	capture := &cplaneRegisterCapture{}
	app := cli.NewApp()
	app.Commands = []*cli.Command{cplaneSubcommand()}
	app.Metadata = map[string]interface{}{clientsKey: &Clients{Plugin: capture}}
	err := app.Run([]string{"test", "cplane", "register", "--name", "mup-plugin",
		"--capability", "mup", "--capability", "evpn"})
	if err != nil {
		t.Fatal(err)
	}
	if got := capture.request.GetCapabilities(); !slices.Equal(got, []string{"mup", "evpn"}) {
		t.Fatalf("capabilities = %v, want them passed through", got)
	}
}

func cplaneRegisterCapabilityUsage(t *testing.T) string {
	t.Helper()
	for _, sub := range cplaneSubcommand().Subcommands {
		if sub.Name != "register" {
			continue
		}
		for _, f := range sub.Flags {
			if f.Names()[0] != "capability" {
				continue
			}
			flag, ok := f.(*cli.StringSliceFlag)
			if !ok {
				t.Fatalf("--capability is %T, want *cli.StringSliceFlag", f)
			}
			return flag.Usage
		}
	}
	t.Fatal("cplane register has no --capability flag")
	return ""
}

// capabilityNamesFromHelp reads the list the usage adds after
// "(repeatable): " and before the closing sentence, dropping the
// parenthesized explanation each name may carry.
func capabilityNamesFromHelp(t *testing.T, usage string) []string {
	t.Helper()
	const start, end = "(repeatable): ", ". Omit"
	i := strings.Index(usage, start)
	if i < 0 {
		t.Fatalf("--capability help is missing %q: %q", start, usage)
	}
	list := usage[i+len(start):]
	j := strings.Index(list, end)
	if j < 0 {
		t.Fatalf("--capability help is missing %q: %q", end, usage)
	}
	list = list[:j]

	var names []string
	depth, begin := 0, 0
	for idx, r := range list {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				names = append(names, capabilityName(list[begin:idx]))
				begin = idx + 1
			}
		}
	}
	names = append(names, capabilityName(list[begin:]))
	return names
}

func capabilityName(entry string) string {
	entry = strings.TrimSpace(entry)
	if i := strings.Index(entry, " ("); i >= 0 {
		entry = entry[:i]
	}
	return strings.TrimSpace(entry)
}

func TestRegisterWarnsAboutBehaviorOutsideBindingRange(t *testing.T) {
	register := &rpc[v1.CplanePluginRegisterRequest, v1.CplanePluginRegisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginRegisterProcedure}
	run := vinberoCLI(t, register)
	_, stderr, err := run("plugin", "cplane", "register", "--name", "p", "--native", "impl",
		"--behavior", "0x7ffe", "--behavior", "0x8000", "--behavior", "0xfffe", "--behavior", "0xffff")
	if err != nil || !slices.Equal(register.got.GetEndpointBehaviors(), []uint32{0x7ffe, 0x8000, 0xfffe, 0xffff}) {
		t.Fatalf("register: %v, %v", register.got, err)
	}
	if strings.Count(stderr, "--behavior") != 2 || !strings.Contains(stderr, "0x7ffe") || !strings.Contains(stderr, "0xffff") {
		t.Errorf("want warnings for both unbindable claims, got %q", stderr)
	}
}
