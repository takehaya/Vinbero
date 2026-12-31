package cli

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/urfave/cli/v2"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPluginRegisterAndUnregister(t *testing.T) {
	elf := filepath.Join(t.TempDir(), "plugin.o")
	if err := os.WriteFile(elf, []byte("\x7fELF plugin bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	register := &rpc[v1.PluginRegisterRequest, v1.PluginRegisterResponse]{procedure: vinberov1connect.PluginServicePluginRegisterProcedure}
	unregister := &rpc[v1.PluginUnregisterRequest, v1.PluginUnregisterResponse]{procedure: vinberov1connect.PluginServicePluginUnregisterProcedure}
	checkRequests(t, []fakeRPC{register, unregister}, []requestCase{
		// The ELF goes to the server as the file's bytes.
		{name: "register", rpc: register, args: []string{"plugin", "register", "--type", "endpoint", "--index", "32", "--prog", elf, "--program", "plugin_counter"},
			want: &v1.PluginRegisterRequest{MapType: "endpoint", Index: 32, BpfElf: []byte("\x7fELF plugin bytes"), Program: "plugin_counter"}},
		{name: "unregister", rpc: unregister, args: []string{"plugin", "unregister", "--type", "headend_v4", "--index", "16"},
			want: &v1.PluginUnregisterRequest{MapType: "headend_v4", Index: 16}},
	})
	checkRejected(t, register, []rejectCase{
		{name: "missing ELF", args: []string{"plugin", "register", "--type", "endpoint", "--index", "32", "--prog", elf + ".missing", "--program", "p"}, wantErr: "plugin.o.missing"},
		{name: "index past 32 bits", args: []string{"plugin", "register", "--type", "endpoint", "--index", "4294967328", "--prog", elf, "--program", "p"}, wantErr: "--index"},
	})
	checkRejected(t, unregister, []rejectCase{
		{name: "unregister index past 32 bits", args: []string{"plugin", "unregister", "--type", "endpoint", "--index", "4294967328"}, wantErr: "--index"},
	})

	checkOutputs(t, vinberoCLI(t, register, unregister), []outputCase{
		{[]string{"plugin", "register", "--type", "endpoint", "--index", "32", "--prog", elf, "--program", "plugin_counter"},
			"Plugin registered: type=endpoint index=32 prog=" + elf + " program=plugin_counter\n"},
		{[]string{"plugin", "unregister", "--type", "headend_v4", "--index", "16"}, "Plugin unregistered: type=headend_v4 index=16\n"},
	})
}

func TestPluginListEmptyJSON(t *testing.T) {
	list := &rpc[v1.PluginListRequest, v1.PluginListResponse]{procedure: vinberov1connect.PluginServicePluginListProcedure}
	checkOutputs(t, vinberoCLI(t, list), []outputCase{
		{[]string{"--json", "plugin", "list"}, "[]\n"},
	})
}

func TestPluginList(t *testing.T) {
	list := &rpc[v1.PluginListRequest, v1.PluginListResponse]{procedure: vinberov1connect.PluginServicePluginListProcedure,
		resp: &v1.PluginListResponse{Plugins: []*v1.PluginInfo{
			{MapType: "endpoint", Slot: 32, Program: "plugin_counter", HasAuxType: true, AuxTypeName: "counter_aux",
				RegisteredAt:  timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
				SharedRoNames: []string{"sid_aux_map", "fdb_map"}, SharedRwNames: []string{"stats_map"}, OwnedMapNames: []string{"counter"}},
			{MapType: "endpoint", Slot: 33, Program: "plugin_anon", HasAuxType: true},
			{MapType: "headend_v4", Slot: 16, Program: "plugin_h"},
		}}}
	checkRequests(t, []fakeRPC{list}, []requestCase{
		{name: "every map type", args: []string{"plugin", "list"}, want: &v1.PluginListRequest{}},
		{name: "one map type", args: []string{"plugin", "list", "--type", "endpoint"}, want: &v1.PluginListRequest{MapTypeFilter: "endpoint"}},
	})
	run := vinberoCLI(t, list)
	checkJSON(t, run, list.resp.Plugins, "plugin", "list")
	checkJSON(t, run, list.resp.Plugins, "plugin", "list", "-v")
	out, _, err := run("plugin", "list")
	if err != nil {
		t.Fatal(err)
	}
	// AUX_TYPE is "-" without a BTF aux type and "(anonymous)" for an
	// unnamed one; REGISTERED is RFC 3339 in UTC.
	checkRows(t, out, []map[string]string{
		{"MAP_TYPE": "endpoint", "SLOT": "32", "PROGRAM": "plugin_counter", "AUX_TYPE": "counter_aux", "REGISTERED": "2026-01-02T03:04:05Z"},
		{"MAP_TYPE": "endpoint", "SLOT": "33", "PROGRAM": "plugin_anon", "AUX_TYPE": "(anonymous)", "REGISTERED": ""},
		{"MAP_TYPE": "headend_v4", "SLOT": "16", "PROGRAM": "plugin_h", "AUX_TYPE": "-", "REGISTERED": ""},
	})

	if strings.Contains(out, "shared_ro") {
		t.Errorf("map linkage printed without -v:\n%s", out)
	}
	out, _, err = run("plugin", "list", "-v")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out,
		"  endpoint/32:\n    shared_ro: [sid_aux_map, fdb_map]\n    shared_rw: [stats_map]\n    owned:     [counter]\n",
		"  headend_v4/16:\n    shared_ro: []\n")
}

func TestPluginAuxCommands(t *testing.T) {
	alloc := &rpc[v1.PluginAuxAllocRequest, v1.PluginAuxAllocResponse]{procedure: vinberov1connect.PluginServicePluginAuxAllocProcedure,
		resp: &v1.PluginAuxAllocResponse{Index: 7}}
	update := &rpc[v1.PluginAuxUpdateRequest, v1.PluginAuxUpdateResponse]{procedure: vinberov1connect.PluginServicePluginAuxUpdateProcedure}
	get := &rpc[v1.PluginAuxGetRequest, v1.PluginAuxGetResponse]{procedure: vinberov1connect.PluginServicePluginAuxGetProcedure,
		resp: &v1.PluginAuxGetResponse{Raw: []byte{0x0a, 0xff}, Owner: "plugin:v1:endpoint:32", HasAuxType: true}}
	free := &rpc[v1.PluginAuxFreeRequest, v1.PluginAuxFreeResponse]{procedure: vinberov1connect.PluginServicePluginAuxFreeProcedure}
	purge := &rpc[v1.PluginAuxPurgeRequest, v1.PluginAuxPurgeResponse]{procedure: vinberov1connect.PluginServicePluginAuxPurgeProcedure,
		resp: &v1.PluginAuxPurgeResponse{PurgedCount: 3}}
	list := &rpc[v1.PluginAuxListRequest, v1.PluginAuxListResponse]{procedure: vinberov1connect.PluginServicePluginAuxListProcedure,
		resp: &v1.PluginAuxListResponse{Entries: []*v1.AuxIndexInfo{{Index: 1, Owner: "builtin"}, {Index: 7, Owner: "plugin:v1:endpoint:32"}}}}
	rpcs := []fakeRPC{alloc, update, get, free, purge, list}
	owner := []string{"--map-type", "endpoint", "--slot", "32"}
	aux := func(op string, args ...string) []string {
		return append(append([]string{"plugin", "aux", op}, owner...), args...)
	}
	checkRequests(t, rpcs, []requestCase{
		{name: "alloc raw", rpc: alloc, args: aux("alloc", "--raw", "0aFF"),
			want: &v1.PluginAuxAllocRequest{MapType: "endpoint", Slot: 32, Payload: &v1.PluginAuxAllocRequest_Raw{Raw: []byte{0x0a, 0xff}}}},
		{name: "alloc JSON", rpc: alloc, args: aux("alloc", "--json", `{"increment":10}`),
			want: &v1.PluginAuxAllocRequest{MapType: "endpoint", Slot: 32, Payload: &v1.PluginAuxAllocRequest_Json{Json: `{"increment":10}`}}},
		{name: "update raw", rpc: update, args: aux("update", "--index", "7", "--raw", "01"),
			want: &v1.PluginAuxUpdateRequest{Index: 7, MapType: "endpoint", Slot: 32, Payload: &v1.PluginAuxUpdateRequest_Raw{Raw: []byte{1}}}},
		{name: "update JSON", rpc: update, args: aux("update", "--index", "7", "--json", "{}"),
			want: &v1.PluginAuxUpdateRequest{Index: 7, MapType: "endpoint", Slot: 32, Payload: &v1.PluginAuxUpdateRequest_Json{Json: "{}"}}},
		{name: "get", rpc: get, args: aux("get", "--index", "7"), want: &v1.PluginAuxGetRequest{Index: 7, MapType: "endpoint", Slot: 32}},
		{name: "free", rpc: free, args: aux("free", "--index", "7"), want: &v1.PluginAuxFreeRequest{Index: 7, MapType: "endpoint", Slot: 32}},
		{name: "purge", rpc: purge, args: aux("purge"), want: &v1.PluginAuxPurgeRequest{MapType: "endpoint", Slot: 32}},
		{name: "list every owner", rpc: list, args: []string{"plugin", "aux", "list"}, want: &v1.PluginAuxListRequest{}},
		{name: "list one slot", rpc: list, args: []string{"plugin", "aux", "list", "--map-type", "endpoint", "--slot", "32", "--match-slot"},
			want: &v1.PluginAuxListRequest{MapType: "endpoint", Slot: 32, MatchSlot: true}},
	})
	checkRejected(t, alloc, []rejectCase{
		{name: "no payload", args: aux("alloc"), wantErr: "one of --json, --json-file or --raw is required"},
		{name: "raw that is not hex", args: aux("alloc", "--raw", "0g"), wantErr: "--raw is not valid hex"},
		{name: "JSON and raw", args: aux("alloc", "--json", "{}", "--raw", "01"), wantErr: "mutually exclusive"},
		{name: "slot is required", args: []string{"plugin", "aux", "alloc", "--map-type", "endpoint", "--raw", "01"}, wantErr: `"slot"`},
	})
	checkRejected(t, update, []rejectCase{
		{name: "update without payload", args: aux("update", "--index", "7"), wantErr: "one of --json, --json-file or --raw is required"},
		{name: "update index past 32 bits", args: aux("update", "--index", "4294967303", "--raw", "01"), wantErr: "--index"},
	})

	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{aux("alloc", "--raw", "01"), "Allocated plugin_aux_index=7\n"},
		{aux("update", "--index", "7", "--raw", "01"), "Updated plugin_aux_index=7\n"},
		{aux("get", "--index", "7"), "owner=plugin:v1:endpoint:32 has_aux_type=true\nraw(hex)=0aff\n"},
		{aux("free", "--index", "7"), "Freed plugin_aux_index=7\n"},
		{aux("purge"), "Purged 3 plugin_aux entries from endpoint/32\n"},
	})
	purge.resp.InUseIndices = []uint32{7, 9}
	checkOutputs(t, vinberoCLI(t, purge), []outputCase{
		{aux("purge"), "Purged 3 plugin_aux entries from endpoint/32\n" +
			"Kept 2 plugin_aux entries that SIDs still use: [7 9]; delete those SIDs and purge again\n"},
	})
	checkJSON(t, run, list.resp.Entries, "plugin", "aux", "list")
	out, _, err := run("plugin", "aux", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{{"INDEX": "1", "OWNER": "builtin"}, {"INDEX": "7", "OWNER": "plugin:v1:endpoint:32"}})
}

// validate runs locally and documents its exit codes: 1 for a contract
// failure, 2 for a file or parse error or a slot type that does not exist.
func TestPluginValidateExitCodes(t *testing.T) {
	// The server refuses an ELF of this size too.
	object := emptyELF(t)
	empty := writeTemp(t, "empty.o", object)
	oversized := object + strings.Repeat("\x00", bpf.MaxPluginELFSize)
	for _, tc := range []struct {
		name, prog, program string
		code                int
		args                []string
	}{
		{name: "unknown slot type", prog: empty, program: "no_such_program", code: 2, args: []string{"--type", "headend"}},
		{name: "missing file", prog: filepath.Join(t.TempDir(), "missing.o"), program: "plugin_counter", code: 2},
		{name: "not an ELF", prog: writeTemp(t, "junk.o", "not an ELF"), program: "plugin_counter", code: 2},
		{name: "larger than the server accepts", prog: writeTemp(t, "big.o", oversized), program: "no_such_program", code: 2},
		{name: "program not in the ELF", prog: empty, program: "no_such_program", code: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := NewApp()
			app.ExitErrHandler = func(*cli.Context, error) {} // keep the test process alive
			out, err := captureStdout(t, func() error {
				return app.Run(append([]string{"vinbero", "plugin", "validate", "--prog", tc.prog, "--program", tc.program}, tc.args...))
			})
			var exit cli.ExitCoder
			if !errors.As(err, &exit) || exit.ExitCode() != tc.code {
				t.Fatalf("err = %v, want exit code %d", err, tc.code)
			}
			if strings.Contains(out, "OK:") {
				t.Errorf("a failed validation printed OK:\n%s", out)
			}
		})
	}
}

// validate stops reading a file past the size the daemon accepts, so a pipe
// or a device given as --prog is not read without end.
func TestPluginValidateStopsReadingPastTheLimit(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "plugin.o")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	const offered = 16 * bpf.MaxPluginELFSize
	written := make(chan int, 1)
	go func() {
		w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			written <- -1
			return
		}
		defer func() { _ = w.Close() }()
		chunk := make([]byte, 64<<10)
		n := 0
		for n < offered {
			m, err := w.Write(chunk)
			n += m
			if err != nil {
				break
			}
		}
		written <- n
	}()
	app := NewApp()
	app.ExitErrHandler = func(*cli.Context, error) {}
	err := app.Run([]string{"vinbero", "plugin", "validate", "--prog", fifo, "--program", "p"})
	var exit cli.ExitCoder
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(err.Error(), "larger than the limit") {
		t.Errorf("err = %v, want exit code 2 for a file past the limit", err)
	}
	// What the pipe holds besides what was read is at most its buffer.
	if n := <-written; n < 0 || n >= offered {
		t.Errorf("validate read %d bytes of the %d offered", n, offered)
	}
}

// emptyELF returns a BPF object that parses and holds no program.
func emptyELF(t *testing.T) string {
	t.Helper()
	const names = "\x00.symtab\x00.strtab\x00"
	hdr := elf.Header64{Type: uint16(elf.ET_REL), Machine: uint16(elf.EM_BPF), Version: 1,
		Shoff: 64, Shentsize: 64, Shnum: 3, Shstrndx: 2}
	copy(hdr.Ident[:], "\x7fELF\x02\x01\x01")
	const data = 64 + 3*64
	var out bytes.Buffer
	for _, v := range []any{hdr, elf.Section64{},
		elf.Section64{Name: 1, Type: uint32(elf.SHT_SYMTAB), Link: 2, Off: data, Size: 2 * elf.Sym64Size, Entsize: elf.Sym64Size},
		elf.Section64{Name: 9, Type: uint32(elf.SHT_STRTAB), Off: data + 2*elf.Sym64Size, Size: uint64(len(names))},
		[2]elf.Sym64{}, []byte(names)} {
		if err := binary.Write(&out, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return out.String()
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
