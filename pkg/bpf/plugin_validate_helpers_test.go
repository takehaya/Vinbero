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
// few bytes in) in argument register arg, the plugin's own map in R1 if arg is
// another, and stack pointers in the rest, so that only arg may be refused.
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
		switch r {
		case arg:
			lead = append(lead, asm.Mov.Reg(r, asm.R6), asm.Add.Imm(r, 4))
		case asm.R1:
			// A map helper gets a map of the plugin's own.
			lead = append(lead, asm.LoadMapPtr(r, 0).WithReference("plugin_counter_map"))
		default:
			lead = append(lead, asm.Mov.Reg(r, asm.RFP), asm.Add.Imm(r, -64))
		}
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
	types := buildBTFSpec(t, []btf.Type{ksyms(kfunc("no_args"), kfunc("two_args", ptr, ptr))})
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
			Maps: map[string]*ebpf.MapSpec{
				"tailcall_ctx_map":   {Name: "tailcall_ctx_map"},
				"plugin_counter_map": {Name: "plugin_counter_map"},
			},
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

// alsoListedHelpers are in helperWrittenArgs besides xdpHelpers: helpers that
// the kernel gives to networking programs in general.
var alsoListedHelpers = []asm.BuiltinFunc{
	asm.FnGetNetnsCookie, asm.FnKtimeGetCoarseNs, asm.FnSkcToMptcpSock, asm.FnSkcToTcp6Sock,
	asm.FnSkcToTcpRequestSock, asm.FnSkcToTcpSock, asm.FnSkcToTcpTimewaitSock, asm.FnSkcToUdp6Sock,
	asm.FnSkcToUnixSock,
}

// helperOutputs are the arguments that the helpers write through, by what each
// helper does in the kernel's source, not by the argument type its prototype
// declares. A helper that is not here writes through none. What the callback
// of bpf_for_each_map_elem writes is checked in the callback.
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
	asm.FnPerfEventOutput:      {asm.R2},
	asm.FnRingbufOutput:        {asm.R1},
	asm.FnRingbufReserve:       {asm.R1},
	asm.FnUserRingbufDrain:     {asm.R1},
	asm.FnTaskStorageGet:       {asm.R1},
	asm.FnTaskStorageDelete:    {asm.R1},
	asm.FnCgrpStorageGet:       {asm.R1},
	asm.FnCgrpStorageDelete:    {asm.R1},
	asm.FnRingbufReserveDynptr: {asm.R1, asm.R4},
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
	for _, fn := range alsoListedHelpers {
		if _, listed := helperWrittenArgs[fn]; !listed {
			t.Errorf("%s is not in helperWrittenArgs", fn)
		}
	}
	for fn := range helperWrittenArgs {
		if !slices.Contains(xdpHelpers, fn) && !slices.Contains(alsoListedHelpers, fn) {
			t.Errorf("%s is in helperWrittenArgs but in neither list of this test", fn)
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
			if want && (err == nil || !strings.Contains(err.Error(), `"tailcall_ctx_map"`)) {
				t.Errorf("%s with the context in %s: want it refused, got %v", fn, r, err)
			}
			if !want && err != nil {
				t.Errorf("%s with the context in %s, which it does not write: %v", fn, r, err)
			}
		}
	}
}

// bloomPeek looks up the value of tailcall_ctx_map and passes a pointer into it
// to bpf_map_peek_elem on the map "seen" or, with inner, on the map that a
// lookup in "seen" returns.
func bloomPeek(inner bool) *ebpf.ProgramSpec {
	ins := asm.Instructions{
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.Mov.Reg(asm.R6, asm.R0),
		asm.LoadMapPtr(asm.R1, 0).WithReference("seen"),
	}
	if inner {
		ins = append(ins,
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "done"),
			asm.Mov.Reg(asm.R1, asm.R0),
		)
	}
	ins = append(ins,
		asm.Mov.Reg(asm.R2, asm.R6),
		asm.Add.Imm(asm.R2, 4),
		asm.FnMapPeekElem.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
	)
	return roSpec("bloom_peek", ins)
}

// bpf_map_peek_elem on a Bloom filter asks whether the filter has the value, so
// the value may be one in a read-only map. So does one on the Bloom filter that
// a lookup in a map of them returns, which goes by the outer map's name.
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
		prog := bloomPeek(tc.inner != nil)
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

// joinedIns is the instructions of parts in turn.
func joinedIns(parts ...asm.Instructions) asm.Instructions {
	var out asm.Instructions
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// joinAt is a program whose block "join" is reached from two paths, the first
// setting R3 by first and the second by second. viaJump says whether the
// second path jumps to the block too or falls through into it. The block runs
// use.
func joinAt(first, second asm.Instructions, viaJump bool, use asm.Instructions) *ebpf.ProgramSpec {
	first, second, use = slices.Clone(first), slices.Clone(second), slices.Clone(use)
	body := joinedIns(
		asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1), asm.JEq.Imm(asm.R9, 0, "second")},
		first,
		asm.Instructions{asm.Ja.Label("join")},
	)
	second[0] = second[0].WithSymbol("second")
	body = joinedIns(body, second)
	if viaJump {
		body = append(body, asm.Ja.Label("join"))
	}
	use[0] = use[0].WithSymbol("join")
	return roSpec("join", joinedIns(body, use, asm.Instructions{asm.Mov.Imm(asm.R0, 0)}))
}

func loadMapInto(r asm.Register, name string) asm.Instructions {
	return asm.Instructions{asm.LoadMapPtr(r, 0).WithReference(name)}
}

// What two paths bring into one block is joined: a value the analysis cannot
// resolve on one of them, here what a kfunc returns or the packet, stays
// unresolved beside a map or the stack of the other, and of two read-only maps
// the integrity map decides how bad the write is.
func TestValidatePluginROWrites_JoinKeepsTheWorst(t *testing.T) {
	store := asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word)}
	kfunc := asm.Instructions{kfuncCall("some_kfunc"), asm.Mov.Reg(asm.R3, asm.R0)}
	packet := asm.Instructions{asm.LoadMem(asm.R3, asm.R9, 0, asm.Word)}
	stack := asm.Instructions{asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -8)}
	for _, other := range []struct {
		name string
		ins  asm.Instructions
	}{{"kfunc", kfunc}, {"packet", packet}} {
		for _, known := range []asm.Instructions{loadMapInto(asm.R3, "plugin_counter_map"), stack} {
			for _, viaJump := range []bool{true, false} {
				err := ValidatePluginProgram(joinAt(known, other.ins, viaJump, store), roSet())
				if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "could not be resolved") {
					t.Errorf("%v or %s, jump %v: want the store refused as unresolved, got %v", known[0], other.name, viaJump, err)
				}
				err = ValidatePluginProgram(joinAt(other.ins, known, viaJump, store), roSet())
				if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "could not be resolved") {
					t.Errorf("%s or %v, jump %v: want the store refused as unresolved, got %v", other.name, known[0], viaJump, err)
				}
			}
		}
	}

	load := asm.Instructions{asm.Mov.Reg(asm.R1, asm.R9), asm.Mov.Imm(asm.R2, 0), asm.Mov.Imm(asm.R4, 4), asm.FnXdpLoadBytes.Call()}
	for _, order := range [][2]string{{"headend_l2_ext_map", "tailcall_ctx_map"}, {"tailcall_ctx_map", "headend_l2_ext_map"}} {
		for _, viaJump := range []bool{true, false} {
			err := ValidatePluginProgram(joinAt(loadMapInto(asm.R3, order[0]), loadMapInto(asm.R3, order[1]), viaJump, load), roSet())
			if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "tailcall_ctx_map") {
				t.Errorf("%v, jump %v: want the write into the integrity map fatal, got: %v", order, viaJump, err)
			}
		}
	}
}

// A block that both a jump and the instruction before it lead to starts with
// what both bring.
func TestValidatePluginROWrites_JumpAndFallThroughJoin(t *testing.T) {
	load := asm.Instructions{asm.Mov.Reg(asm.R1, asm.R9), asm.Mov.Imm(asm.R2, 0), asm.Mov.Imm(asm.R4, 4), asm.FnXdpLoadBytes.Call()}
	stack := asm.Instructions{asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -16)}
	for _, tc := range []struct {
		name          string
		first, second asm.Instructions
	}{
		{"context by the jump", loadMapInto(asm.R3, "tailcall_ctx_map"), stack},
		{"context by falling through", stack, loadMapInto(asm.R3, "tailcall_ctx_map")},
	} {
		err := ValidatePluginProgram(joinAt(tc.first, tc.second, false, load), roSet())
		if !errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Errorf("%s: want the write into tailcall_ctx_map refused, got: %v", tc.name, err)
		}
	}
	err := ValidatePluginProgram(joinAt(stack, joinedIns(stack, asm.Instructions{asm.Add.Imm(asm.R3, -8)}), false, load), roSet())
	if err != nil {
		t.Errorf("two stack buffers: %v", err)
	}
}

// A peek on a Bloom filter on one path and on a queue on another may write the
// value: R2 is checked.
func TestValidatePluginCollection_PeekOnJoinedMaps(t *testing.T) {
	peek := joinedIns(loadMapInto(asm.R2, "tailcall_ctx_map"), asm.Instructions{asm.FnMapPeekElem.Call()})
	for _, viaJump := range []bool{true, false} {
		for _, order := range [][2]string{{"seen", "queue"}, {"queue", "seen"}} {
			prog := joinAt(loadMapInto(asm.R1, order[0]), loadMapInto(asm.R1, order[1]), viaJump, peek)
			spec := &ebpf.CollectionSpec{
				Maps: map[string]*ebpf.MapSpec{
					"seen":             {Name: "seen", Type: ebpf.BloomFilter},
					"queue":            {Name: "queue", Type: ebpf.Queue},
					"tailcall_ctx_map": {Name: "tailcall_ctx_map", Type: ebpf.PerCPUArray},
				},
				Programs: map[string]*ebpf.ProgramSpec{"join": prog},
			}
			if _, err := ValidatePluginCollection(spec, "join", roSet()); !errors.Is(err, ErrPluginIntegrityMapWrite) {
				t.Errorf("%v, jump %v: want the queue's peek into tailcall_ctx_map refused, got: %v", order, viaJump, err)
			}
		}
	}
}

// The callback of bpf_for_each_map_elem gets a writable pointer to each value:
// a callback that reads it is accepted, one that writes it is refused.
func TestValidatePluginROWrites_ForEachOverReadOnlyMap(t *testing.T) {
	prog := func(callback asm.Instructions) *ebpf.ProgramSpec {
		return roSpec("each", joinedIns(asm.Instructions{
			asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
			loadFuncPtr(asm.R2, "cb"),
			asm.Mov.Imm(asm.R3, 0),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnForEachMapElem.Call(),
			asm.Ja.Label("out"),
		}, callback, asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		}))
	}
	read := asm.Instructions{asm.LoadMem(asm.R4, asm.R3, 0, asm.Word).WithSymbol("cb")}
	if err := ValidatePluginProgram(prog(read), roSet()); err != nil {
		t.Errorf("a callback that reads each value: %v", err)
	}
	write := asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("cb")}
	if err := ValidatePluginProgram(prog(write), roSet()); !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("want a callback that writes each value of tailcall_ctx_map refused, got: %v", err)
	}
}

// A loop whose test clang puts after its body: the body is reached only by the
// jump back from the test. Before that jump is seen the body is not reached at
// all, which is not a value that cannot be resolved.
func TestValidatePluginROWrites_LoopBodyBelowItsTest(t *testing.T) {
	// R6 points into the plugin's own map, R8 into tailcall_ctx_map. The
	// body writes through target, and the store after the loop through R6.
	loop := func(store asm.Instructions) *ebpf.ProgramSpec {
		body := slices.Clone(store)
		body[0] = body[0].WithSymbol("body")
		return roSpec("loop", joinedIns(asm.Instructions{
			asm.Mov.Reg(asm.R9, asm.R1),
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "done"),
			asm.Mov.Reg(asm.R8, asm.R0),
			asm.LoadMapPtr(asm.R1, 0).WithReference("plugin_counter_map"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "done"),
			asm.Mov.Reg(asm.R6, asm.R0),
			asm.Mov.Imm(asm.R7, 0),
			asm.Ja.Label("cond"),
		}, body, asm.Instructions{
			asm.Add.Imm(asm.R7, 1),
			asm.JLT.Imm(asm.R7, 10, "body").WithSymbol("cond"),
			asm.StoreImm(asm.R6, 0, 2, asm.Word),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
		}))
	}
	for _, store := range []func(target asm.Register) asm.Instructions{
		func(target asm.Register) asm.Instructions {
			return asm.Instructions{asm.StoreImm(target, 0, 1, asm.Word)}
		},
		func(target asm.Register) asm.Instructions {
			return asm.Instructions{asm.Mov.Reg(asm.R3, target), asm.Mov.Reg(asm.R1, asm.R9), asm.Mov.Imm(asm.R2, 0),
				asm.Mov.Imm(asm.R4, 4), asm.FnXdpLoadBytes.Call()}
		},
	} {
		own := store(asm.R6)
		if err := ValidatePluginProgram(loop(own), roSet()); err != nil {
			t.Errorf("%v: a write into the plugin's own map in a loop: %v", own[len(own)-1], err)
		}
		// The body is checked too, with what the jump back brings.
		shared := store(asm.R8)
		err := ValidatePluginProgram(loop(shared), roSet())
		if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "tailcall_ctx_map") {
			t.Errorf("%v: want the write into tailcall_ctx_map in the loop body refused, got %v", shared[len(shared)-1], err)
		}
	}
}

// Trailing code that nothing reaches leaves the scan's last instruction
// unreached; the next pass must still start at the entry and check it.
func TestValidatePluginROWrites_EveryPassStartsAtTheEntry(t *testing.T) {
	prog := buildSpec("dead_tail", ebpf.XDP, asm.Instructions{
		asm.Mov.Reg(asm.R9, asm.R1),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.StoreImm(asm.R0, 0, 7, asm.Word),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("done"),
		asm.Mov.Reg(asm.R1, asm.R9),
		asm.Mov.Reg(asm.R2, asm.R0),
		callToSymbol(SymTailcallEpilogue),
		asm.Return(),
		asm.Mov.Imm(asm.R0, 0),
	})
	err := ValidatePluginProgram(prog, roSet())
	if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "tailcall_ctx_map") {
		t.Fatalf("want the store into tailcall_ctx_map refused, got %v", err)
	}
}

// In a function, a register that one path into a block got from the call site
// and another from a lookup of an integrity map holds a pointer into it.
func TestValidatePluginROWrites_SeedJoinedWithIntegrityMap(t *testing.T) {
	main := lookupAndCall("plugin_counter_map", "sub", "sub_done")
	main = append(main, callToSymbol(SymTailcallEpilogue), asm.Return())
	sub := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("sub"),
		asm.JEq.Imm(asm.R2, 0, "write"),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.Mov.Reg(asm.R6, asm.R0),
		asm.StoreImm(asm.R6, 0, 7, asm.Word).WithSymbol("write"),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		asm.Return(),
	}
	err := ValidatePluginProgram(buildSpec("seed_join", ebpf.XDP, append(main, sub...)), roSet())
	if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "tailcall_ctx_map") {
		t.Fatalf("want the write into tailcall_ctx_map refused, got: %v", err)
	}
}

// An error names a helper as a C program calls it.
func TestHelperCName(t *testing.T) {
	for fn, want := range map[asm.BuiltinFunc]string{
		asm.FnXdpLoadBytes:        "bpf_xdp_load_bytes",
		asm.FnGetNsCurrentPidTgid: "bpf_get_ns_current_pid_tgid",
		asm.FnSkcToTcp6Sock:       "bpf_skc_to_tcp6_sock",
		asm.FnL3CsumReplace:       "bpf_l3_csum_replace",
		asm.FnMapPeekElem:         "bpf_map_peek_elem",
	} {
		if got := helperCName(fn); got != want {
			t.Errorf("%v: got %q, want %q", fn, got, want)
		}
	}
}

// tctxThen looks up the value of tailcall_ctx_map into R6, with R9 holding
// the context, and goes on with rest; a miss goes to "done".
func tctxThen(rest asm.Instructions) *ebpf.ProgramSpec {
	return roSpec("then", joinedIns(asm.Instructions{
		asm.Mov.Reg(asm.R9, asm.R1),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("tailcall_ctx_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.Mov.Reg(asm.R6, asm.R0),
	}, rest, asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol("done")}))
}

// A pointer that is 0 on one path and a lookup's result on the other is that
// map's where a NULL check lets a store through: no store goes through 0. 0
// plus a pointer is no longer 0.
func TestValidatePluginROWrites_ZeroOrLookupJoin(t *testing.T) {
	prog := func(own string) *ebpf.ProgramSpec {
		return tctxThen(asm.Instructions{
			asm.LoadMem(asm.R3, asm.R6, 0, asm.Byte),
			asm.Mov.Imm(asm.R7, 0),
			asm.JEq.Imm(asm.R3, 0, "join"),
			asm.LoadMapPtr(asm.R1, 0).WithReference(own),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.Mov.Reg(asm.R7, asm.R0),
			asm.JEq.Imm(asm.R7, 0, "done").WithSymbol("join"),
			asm.StoreImm(asm.R7, 0, 1, asm.Word),
		})
	}
	if err := ValidatePluginProgram(prog("plugin_counter_map"), roSet()); err != nil {
		t.Errorf("0 or the plugin's own map: %v", err)
	}
	if err := ValidatePluginProgram(prog("sid_aux_map"), roSet()); !errors.Is(err, ErrPluginROWrite) ||
		!strings.Contains(err.Error(), "sid_aux_map") {
		t.Errorf("0 or sid_aux_map: want the store refused, got %v", err)
	}
	sum := tctxThen(asm.Instructions{
		asm.LoadMem(asm.R3, asm.R6, 0, asm.Byte),
		asm.Mov.Imm(asm.R7, 0),
		asm.Add.Reg(asm.R7, asm.R6),
		asm.JEq.Imm(asm.R3, 0, "join"),
		asm.LoadMapPtr(asm.R1, 0).WithReference("plugin_counter_map"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.JEq.Imm(asm.R7, 0, "done").WithSymbol("join"),
		asm.StoreImm(asm.R7, 0, 1, asm.Word),
	})
	if err := ValidatePluginProgram(sum, roSet()); !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("0 plus a pointer into tailcall_ctx_map, or the plugin's own map: want the store refused, got %v", err)
	}
}

// A peek on one of two Bloom filters, chosen by a branch or by the caller of a
// shared function, queries a value of the tail-call context. With a queue as
// one of the two, the peek may write it.
func TestValidatePluginROWrites_PeekOnEitherBloomFilter(t *testing.T) {
	branch := tctxThen(asm.Instructions{
		asm.LoadMem(asm.R3, asm.R6, 0, asm.Byte),
		asm.JEq.Imm(asm.R3, 0, "second"),
		asm.LoadMapPtr(asm.R1, 0).WithReference("seen_a"),
		asm.Ja.Label("peek"),
		asm.LoadMapPtr(asm.R1, 0).WithReference("seen_b").WithSymbol("second"),
		asm.Mov.Reg(asm.R2, asm.R6).WithSymbol("peek"),
		asm.Add.Imm(asm.R2, 4),
		asm.FnMapPeekElem.Call(),
	})
	shared := buildSpec("shared", ebpf.XDP, joinedIns(tctxThen(asm.Instructions{
		asm.LoadMapPtr(asm.R1, 0).WithReference("seen_a"),
		asm.Mov.Reg(asm.R2, asm.R6),
		callToSymbol("has"),
		asm.LoadMapPtr(asm.R1, 0).WithReference("seen_b"),
		asm.Mov.Reg(asm.R2, asm.R6),
		callToSymbol("has"),
	}).Instructions, asm.Instructions{
		asm.Add.Imm(asm.R2, 4).WithSymbol("has"),
		asm.FnMapPeekElem.Call(),
		asm.Return(),
	}))
	for name, prog := range map[string]*ebpf.ProgramSpec{"branch": branch, "shared function": shared} {
		for _, second := range []ebpf.MapType{ebpf.BloomFilter, ebpf.Queue} {
			spec := &ebpf.CollectionSpec{
				Maps: map[string]*ebpf.MapSpec{
					"tailcall_ctx_map": {Name: "tailcall_ctx_map"},
					"seen_a":           {Name: "seen_a", Type: ebpf.BloomFilter},
					"seen_b":           {Name: "seen_b", Type: second},
				},
				Programs: map[string]*ebpf.ProgramSpec{prog.Name: prog},
			}
			_, err := ValidatePluginCollection(spec, prog.Name, roSet())
			if second == ebpf.BloomFilter && err != nil {
				t.Errorf("%s, two Bloom filters: %v", name, err)
			}
			if second == ebpf.Queue && !errors.Is(err, ErrPluginIntegrityMapWrite) {
				t.Errorf("%s, a Bloom filter and a queue: want the peek into tailcall_ctx_map refused, got %v", name, err)
			}
		}
	}
}
