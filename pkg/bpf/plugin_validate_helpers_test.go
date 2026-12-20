package bpf

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// The tc ingress program redirects by XDP metadata, so a plugin must not be
// able to write any, wherever in its program it makes the call.
func TestValidatePluginProgram_ForbiddenHelper_XdpAdjustMeta(t *testing.T) {
	prog := buildSpec("meta", ebpf.XDP, asm.Instructions{
		callToSymbol("forge_meta"),
		callToSymbol(SymTailcallEpilogue),
		asm.Return(),
		asm.Mov.Imm(asm.R2, -32).WithSymbol("forge_meta"),
		asm.FnXdpAdjustMeta.Call(),
		asm.Return(),
	})
	err := ValidatePluginProgram(prog, nil)
	if err == nil || !strings.Contains(err.Error(), "bpf_xdp_adjust_meta") {
		t.Fatalf("a subprogram calling bpf_xdp_adjust_meta must be refused by name, got: %v", err)
	}
}

// helperArgSpec looks mapName up and calls fn with the value pointer (moved a
// few bytes in) in argument register arg, and stack pointers in the others.
func helperArgSpec(mapName string, call asm.Instruction, arg asm.Register) *ebpf.ProgramSpec {
	lead := asm.Instructions{
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.Mov.Reg(asm.R6, asm.R0),
	}
	for r := asm.R1; r <= asm.R5; r++ {
		if r == arg {
			lead = append(lead, asm.Mov.Reg(r, asm.R6), asm.Add.Imm(r, 4))
			continue
		}
		lead = append(lead, asm.Mov.Reg(r, asm.RFP), asm.Add.Imm(r, -64))
	}
	lead = append(lead, call, asm.Mov.Imm(asm.R0, 0).WithSymbol("done"))
	return roSpec("helper_arg", lead)
}

func kfuncCall(name string) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call),
		Src:      asm.PseudoKfuncCall,
		Constant: -1,
	}.WithReference(name)
}

// A helper that writes through a pointer argument writes the map the pointer
// points into, as a store would. The argument is named in the error.
func TestValidatePluginROWrites_HelperOutputIntoROMapRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		call asm.Instruction
		arg  asm.Register
	}{
		{"xdp_load_bytes", asm.FnXdpLoadBytes.Call(), asm.R3},
		{"fib_lookup", asm.FnFibLookup.Call(), asm.R2},
		{"check_mtu", asm.FnCheckMtu.Call(), asm.R3},
		{"map_peek_elem", asm.FnMapPeekElem.Call(), asm.R2},
		{"snprintf", asm.FnSnprintf.Call(), asm.R1},
		{"strtol", asm.FnStrtol.Call(), asm.R4},
		{"probe_read_kernel", asm.FnProbeReadKernel.Call(), asm.R1},
		{"dynptr_from_mem", asm.FnDynptrFromMem.Call(), asm.R1},
		{"dynptr_read", asm.FnDynptrRead.Call(), asm.R1},
		{"unlisted_helper", asm.FnGetStack.Call(), asm.R2},
		{"kfunc", kfuncCall("bpf_dynptr_slice"), asm.R3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Every read-only map, integrity map or not: fdb_map and
			// tailcall_ctx_map have no BPF_F_RDONLY_PROG at all, and on
			// kernels up to 6.18 bpf_fib_lookup writes the others too.
			for mapName := range roSet() {
				err := ValidatePluginProgram(helperArgSpec(mapName, tc.call, tc.arg), roSet())
				if !errors.Is(err, ErrPluginROWrite) {
					t.Fatalf("%s: want ErrPluginROWrite, got: %v", mapName, err)
				}
				if !strings.Contains(err.Error(), mapName) || !strings.Contains(err.Error(), "argument "+tc.arg.String()) {
					t.Errorf("error should name %s and argument %s, got: %v", mapName, tc.arg, err)
				}
				_, integrity := integrityMapNames[mapName]
				if got := errors.Is(err, ErrPluginIntegrityMapWrite); got != integrity {
					t.Errorf("%s: fatal under ro_enforce=warn = %v, want %v", mapName, got, integrity)
				}
			}
		})
	}
}

// The same helpers with the pointer where they only read, and with a
// plugin-owned map, must pass.
func TestValidatePluginROWrites_HelperInputFromROMapAllowed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mapName string
		call    asm.Instruction
		arg     asm.Register
	}{
		{"lookup_key", "sid_aux_map", asm.FnMapLookupElem.Call(), asm.R2},
		{"xdp_store_bytes", "headend_v6_map", asm.FnXdpStoreBytes.Call(), asm.R3},
		{"csum_diff", "headend_v6_map", asm.FnCsumDiff.Call(), asm.R3},
		{"ringbuf_output", "tailcall_ctx_map", asm.FnRingbufOutput.Call(), asm.R2},
		{"strtol_input", "sid_aux_map", asm.FnStrtol.Call(), asm.R1},
		{"storage_initial_value", "tailcall_ctx_map", asm.FnTaskStorageGet.Call(), asm.R3},
		{"stale_register", "tailcall_ctx_map", asm.FnGetPrandomU32.Call(), asm.R3},
		{"stale_register_current", "tailcall_ctx_map", asm.FnGetCurrentPidTgid.Call(), asm.R1},
		{"owned_load_bytes", "plugin_counter_map", asm.FnXdpLoadBytes.Call(), asm.R3},
		{"scratch_fib_lookup", "scratch_map", asm.FnFibLookup.Call(), asm.R2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePluginProgram(helperArgSpec(tc.mapName, tc.call, tc.arg), roSet()); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

// The pointer may also reach the helper as an argument of a subprogram.
func TestValidatePluginROWrites_HelperOutputInSubprogramRejected(t *testing.T) {
	main := lookupAndCall("tailcall_ctx_map", "fill", "fill_done")
	main = append(main, callToSymbol(SymTailcallEpilogue), asm.Return())
	sub := asm.Instructions{
		asm.Mov.Reg(asm.R3, asm.R1).WithSymbol("fill"),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Imm(asm.R4, 4),
		asm.FnXdpLoadBytes.Call(),
		asm.Return(),
	}
	err := ValidatePluginProgram(buildSpec("sub_fill", ebpf.XDP, append(main, sub...)), roSet())
	if !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Fatalf("want ErrPluginIntegrityMapWrite, got: %v", err)
	}
}

// A map helper changes the map itself, so the error must not suggest passing
// other memory in its place.
func TestValidatePluginROWrites_MapHelperErrorNamesTheChange(t *testing.T) {
	err := ValidatePluginProgram(subprogramMapHelperSpec("update", "headend_l2_map"), roSet())
	if err == nil || !strings.Contains(err.Error(), `changes read-only map "headend_l2_map"`) {
		t.Fatalf("got: %v", err)
	}
}

// A register that holds no argument of a kfunc says nothing about the call.
// clang leaves a subprogram's own arguments there, such as the pointer into the
// tail-call context that the SDK examples pass around.
func TestValidatePluginCollection_KfuncArgumentsByPrototype(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	ptr := &btf.Pointer{Target: u32}
	kfunc := func(name string, params ...btf.Type) *btf.Func {
		proto := &btf.FuncProto{Return: u32}
		for _, p := range params {
			proto.Params = append(proto.Params, btf.FuncParam{Name: "arg", Type: p})
		}
		return &btf.Func{Name: name, Type: proto, Linkage: btf.ExternFunc}
	}
	types := buildBTFSpec(t, []btf.Type{kfunc("no_args"), kfunc("two_args", ptr, ptr)})
	for _, tc := range []struct {
		kfunc string
		arg   asm.Register
		ok    bool
	}{
		{"no_args", asm.R1, true},
		{"two_args", asm.R2, false},
		{"two_args", asm.R3, true},
		{"not_in_btf", asm.R5, false},
	} {
		spec := &ebpf.CollectionSpec{
			Maps:     map[string]*ebpf.MapSpec{"tailcall_ctx_map": {Name: "tailcall_ctx_map"}},
			Programs: map[string]*ebpf.ProgramSpec{"p": helperArgSpec("tailcall_ctx_map", kfuncCall(tc.kfunc), tc.arg)},
			Types:    types,
		}
		_, err := ValidatePluginCollection(spec, "p", roSet())
		if (err == nil) != tc.ok {
			t.Errorf("%s with the context in %s: accepted = %v, want %v (%v)", tc.kfunc, tc.arg, err == nil, tc.ok, err)
		}
	}
}

// xdpHelpers are the helpers the kernel offers to an XDP program.
var xdpHelpers = []asm.BuiltinFunc{
	asm.FnCgrpStorageDelete, asm.FnCgrpStorageGet, asm.FnCheckMtu, asm.FnCsumDiff,
	asm.FnCurrentTaskUnderCgroup, asm.FnDynptrData, asm.FnDynptrFromMem, asm.FnDynptrRead,
	asm.FnDynptrWrite, asm.FnFibLookup, asm.FnFindVma, asm.FnForEachMapElem, asm.FnGetBranchSnapshot,
	asm.FnGetCgroupClassid, asm.FnGetCurrentAncestorCgroupId, asm.FnGetCurrentCgroupId,
	asm.FnGetCurrentComm, asm.FnGetCurrentPidTgid, asm.FnGetCurrentTask, asm.FnGetCurrentTaskBtf,
	asm.FnGetCurrentUidGid, asm.FnGetNsCurrentPidTgid, asm.FnGetNumaNodeId, asm.FnGetPrandomU32,
	asm.FnGetSmpProcessorId, asm.FnGetTaskStack, asm.FnJiffies64, asm.FnKptrXchg, asm.FnKtimeGetBootNs,
	asm.FnKtimeGetNs, asm.FnKtimeGetTaiNs, asm.FnLoop, asm.FnMapDeleteElem, asm.FnMapLookupElem,
	asm.FnMapLookupPercpuElem, asm.FnMapPeekElem, asm.FnMapPopElem, asm.FnMapPushElem,
	asm.FnMapUpdateElem, asm.FnPerCpuPtr, asm.FnPerfEventOutput, asm.FnPerfEventRead,
	asm.FnPerfEventReadValue, asm.FnProbeReadKernel, asm.FnProbeReadKernelStr, asm.FnProbeReadUser,
	asm.FnProbeReadUserStr, asm.FnRedirect, asm.FnRedirectMap, asm.FnRingbufDiscard,
	asm.FnRingbufDiscardDynptr, asm.FnRingbufOutput, asm.FnRingbufQuery, asm.FnRingbufReserve,
	asm.FnRingbufReserveDynptr, asm.FnRingbufSubmit, asm.FnRingbufSubmitDynptr, asm.FnSendSignal,
	asm.FnSendSignalThread, asm.FnSkLookupTcp, asm.FnSkLookupUdp, asm.FnSkRelease, asm.FnSkcLookupTcp,
	asm.FnSnprintf, asm.FnSnprintfBtf, asm.FnSpinLock, asm.FnSpinUnlock, asm.FnStrncmp, asm.FnStrtol,
	asm.FnStrtoul, asm.FnTailCall, asm.FnTaskPtRegs, asm.FnTaskStorageDelete, asm.FnTaskStorageGet,
	asm.FnTcpCheckSyncookie, asm.FnTcpGenSyncookie, asm.FnTcpRawCheckSyncookieIpv4,
	asm.FnTcpRawCheckSyncookieIpv6, asm.FnTcpRawGenSyncookieIpv4, asm.FnTcpRawGenSyncookieIpv6,
	asm.FnThisCpuPtr, asm.FnTimerCancel, asm.FnTimerInit, asm.FnTimerSetCallback, asm.FnTimerStart,
	asm.FnTracePrintk, asm.FnTraceVprintk, asm.FnUserRingbufDrain, asm.FnXdpAdjustHead,
	asm.FnXdpAdjustMeta, asm.FnXdpAdjustTail, asm.FnXdpGetBuffLen, asm.FnXdpLoadBytes,
	asm.FnXdpStoreBytes,
}

// helperOutputs are the arguments that the helpers write through, by their
// prototypes in the kernel. A helper that is not here writes through none.
var helperOutputs = map[asm.BuiltinFunc][]asm.Register{
	asm.FnMapUpdateElem:        {asm.R1},
	asm.FnMapDeleteElem:        {asm.R1},
	asm.FnMapPushElem:          {asm.R1},
	asm.FnMapPopElem:           {asm.R1, asm.R2},
	asm.FnMapPeekElem:          {asm.R2},
	asm.FnXdpLoadBytes:         {asm.R3},
	asm.FnFibLookup:            {asm.R2},
	asm.FnCheckMtu:             {asm.R3},
	asm.FnGetCurrentComm:       {asm.R1},
	asm.FnGetNsCurrentPidTgid:  {asm.R3},
	asm.FnGetTaskStack:         {asm.R2},
	asm.FnGetBranchSnapshot:    {asm.R1},
	asm.FnSnprintf:             {asm.R1},
	asm.FnSnprintfBtf:          {asm.R1},
	asm.FnStrtol:               {asm.R4},
	asm.FnStrtoul:              {asm.R4},
	asm.FnProbeReadKernel:      {asm.R1},
	asm.FnProbeReadKernelStr:   {asm.R1},
	asm.FnProbeReadUser:        {asm.R1},
	asm.FnProbeReadUserStr:     {asm.R1},
	asm.FnPerfEventReadValue:   {asm.R3},
	asm.FnRingbufReserveDynptr: {asm.R4},
	asm.FnRingbufSubmitDynptr:  {asm.R1},
	asm.FnRingbufDiscardDynptr: {asm.R1},
	asm.FnDynptrFromMem:        {asm.R1, asm.R4},
	asm.FnDynptrRead:           {asm.R1},
	asm.FnTimerInit:            {asm.R1},
	asm.FnTimerSetCallback:     {asm.R1},
	asm.FnTimerStart:           {asm.R1},
	asm.FnTimerCancel:          {asm.R1},
	asm.FnSpinLock:             {asm.R1},
	asm.FnSpinUnlock:           {asm.R1},
	asm.FnKptrXchg:             {asm.R1},
}

// For a helper of the table, a pointer into a read-only map is refused in the
// arguments the helper writes through and in no other. A helper that the table
// lacks would be refused in all five, also in registers that are no argument of
// it.
func TestHelperWrittenArgs_AreTheOutputs(t *testing.T) {
	for _, fn := range xdpHelpers {
		_, listed := helperWrittenArgs[fn]
		if _, forbidden := ForbiddenHelpers[fn]; !listed && !forbidden {
			t.Errorf("%s is neither in helperWrittenArgs nor forbidden", fn)
		}
	}
	for fn := range helperOutputs {
		if _, listed := helperWrittenArgs[fn]; !listed {
			t.Errorf("%s is not in helperWrittenArgs", fn)
		}
	}
	for fn := range helperWrittenArgs {
		for r := asm.R1; r <= asm.R5; r++ {
			want := slices.Contains(helperOutputs[fn], r)
			err := checkROWrites(helperArgSpec("tailcall_ctx_map", fn.Call(), r), nil, roSet())
			// A map helper without a map in R1 is refused as well, for that.
			got := err != nil && strings.Contains(err.Error(), `"tailcall_ctx_map"`)
			if got != want {
				t.Errorf("%s with the context in %s: refused = %v, want %v (%v)", fn, r, got, want, err)
			}
		}
	}
}

// bpf_map_peek_elem on a Bloom filter asks whether the filter has the value, so
// the value may be one in a read-only map. So does one on the Bloom filter a map
// of them gives, which goes by the outer map's name.
func TestValidatePluginCollection_BloomFilterQuery(t *testing.T) {
	bloom, queue := &ebpf.MapSpec{Type: ebpf.BloomFilter}, &ebpf.MapSpec{Type: ebpf.Queue}
	for _, tc := range []struct {
		kind  ebpf.MapType
		inner *ebpf.MapSpec
		ok    bool
	}{
		{ebpf.BloomFilter, nil, true},
		{ebpf.Queue, nil, false},
		{ebpf.ArrayOfMaps, bloom, true},
		{ebpf.HashOfMaps, bloom, true},
		{ebpf.ArrayOfMaps, queue, false},
	} {
		prog := helperArgSpec("tailcall_ctx_map", asm.FnMapPeekElem.Call(), asm.R2)
		call := slices.IndexFunc(prog.Instructions, func(in asm.Instruction) bool {
			return in.IsBuiltinCall() && in.Constant == int64(asm.FnMapPeekElem)
		})
		prog.Instructions = slices.Insert(prog.Instructions, call, asm.LoadMapPtr(asm.R1, 0).WithReference("seen"))
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"tailcall_ctx_map": {Name: "tailcall_ctx_map"},
				"seen":             {Name: "seen", Type: tc.kind, InnerMap: tc.inner},
			},
			Programs: map[string]*ebpf.ProgramSpec{"p": prog},
		}
		_, err := ValidatePluginCollection(spec, "p", roSet())
		if (err == nil) != tc.ok {
			t.Errorf("peek on a %s: accepted = %v, want %v (%v)", tc.kind, err == nil, tc.ok, err)
		}
	}
}

// loadBytesAtBranch calls bpf_xdp_load_bytes in a block that only a conditional
// jump leads to, with output in R3 at that jump and other in R3 at the end of
// the block laid out before it.
func loadBytesAtBranch(output, other asm.Instruction) *ebpf.ProgramSpec {
	return roSpec("branch", asm.Instructions{
		asm.Mov.Reg(asm.R9, asm.R1),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.Mov.Reg(asm.R6, asm.R0),
		output,
		asm.LoadMem(asm.R7, asm.R9, 0, asm.Word),
		asm.JEq.Imm(asm.R7, 0, "load"),
		other,
		asm.LoadMem(asm.R7, asm.R3, 0, asm.Byte),
		asm.Ja.Label("done"),
		asm.Mov.Reg(asm.R1, asm.R9).WithSymbol("load"),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Imm(asm.R4, 4),
		asm.FnXdpLoadBytes.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
	})
}

// What a block assigned before an unconditional jump does not reach the block
// laid out after it.
func TestValidatePluginROWrites_JumpEndsThePath(t *testing.T) {
	stack, context := asm.Mov.Reg(asm.R3, asm.RFP), asm.Mov.Reg(asm.R3, asm.R6)
	if err := ValidatePluginProgram(loadBytesAtBranch(stack, context), roSet()); err != nil {
		t.Errorf("a stack buffer was taken for the context of another path: %v", err)
	}
	if err := ValidatePluginProgram(loadBytesAtBranch(context, stack), roSet()); !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("the context at the jump was taken for a stack buffer of another path: %v", err)
	}
}

// Of several jumps to a block, one that brings a read-only map is enough.
func TestValidatePluginROWrites_JumpsToOneBlock(t *testing.T) {
	prog := roSpec("two_jumps", asm.Instructions{
		asm.Mov.Reg(asm.R9, asm.R1),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.JEq.Imm(asm.R9, 1, "load"),
		asm.Mov.Reg(asm.R3, asm.R0),
		asm.JEq.Imm(asm.R9, 2, "load"),
		asm.Ja.Label("done"),
		asm.Mov.Imm(asm.R2, 0).WithSymbol("load"),
		asm.FnXdpLoadBytes.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
	})
	if err := ValidatePluginProgram(prog, roSet()); !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("want ErrPluginIntegrityMapWrite, got: %v", err)
	}
}

// A block that only a jump from further down leads to starts with what the
// registers hold at that jump, not with what the block before it left.
func TestValidatePluginROWrites_JumpFromBelow(t *testing.T) {
	prog := func(output, other asm.Register) *ebpf.ProgramSpec {
		return roSpec("from_below", asm.Instructions{
			asm.Mov.Reg(asm.R9, asm.R1),
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "done"),
			asm.Mov.Reg(asm.R6, asm.R0),
			asm.Mov.Reg(asm.R7, asm.RFP),
			asm.Add.Imm(asm.R7, -16),
			asm.Mov.Reg(asm.R3, other),
			asm.LoadMem(asm.R2, asm.R6, 4, asm.Byte),
			asm.JEq.Imm(asm.R2, 32, "pick"),
			asm.Ja.Label("done"),
			asm.Mov.Reg(asm.R1, asm.R9).WithSymbol("load"),
			asm.Mov.Imm(asm.R2, 0),
			asm.Mov.Imm(asm.R4, 4),
			asm.FnXdpLoadBytes.Call(),
			asm.Ja.Label("done"),
			asm.Mov.Reg(asm.R3, output).WithSymbol("pick"),
			asm.Ja.Label("load"),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
		})
	}
	if err := ValidatePluginProgram(prog(asm.R7, asm.R6), roSet()); err != nil {
		t.Errorf("the context of another path was taken for the buffer: %v", err)
	}
	if err := ValidatePluginProgram(prog(asm.R6, asm.R7), roSet()); !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("the buffer of another path was taken for the context: %v", err)
	}
}
