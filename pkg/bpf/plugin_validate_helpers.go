package bpf

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"slices"
)

// helperArgs is a set of helper argument positions; bit n-1 is argument Rn.
type helperArgs uint8

const (
	argR1 helperArgs = 1 << iota
	argR2
	argR3
	argR4
	argR5

	argsNone helperArgs = 0
	argsAll             = argR1 | argR2 | argR3 | argR4 | argR5
)

// helperSizedArgs lists the written arguments of helperWrittenArgs that are
// memory whose length the helper takes in the next argument, an
// ARG_CONST_SIZE or ARG_CONST_SIZE_OR_ZERO that the verifier checks the memory
// against: the helper writes no further. bpf_fib_lookup writes the struct of
// its params, and refuses a length shorter than that.
var helperSizedArgs = map[asm.BuiltinFunc]helperArgs{
	asm.FnXdpLoadBytes:        argR3,
	asm.FnFibLookup:           argR2,
	asm.FnGetCurrentComm:      argR1,
	asm.FnGetNsCurrentPidTgid: argR3,
	asm.FnGetTaskStack:        argR2,
	asm.FnGetBranchSnapshot:   argR1,
	asm.FnSnprintf:            argR1,
	asm.FnSnprintfBtf:         argR1,
	asm.FnProbeReadKernel:     argR1,
	asm.FnProbeReadKernelStr:  argR1,
	asm.FnProbeReadUser:       argR1,
	asm.FnProbeReadUserStr:    argR1,
	asm.FnPerfEventReadValue:  argR3,
	asm.FnDynptrFromMem:       argR1,
	asm.FnDynptrRead:          argR1,
}

// helperFixedOutputs gives the size of the written arguments of
// helperWrittenArgs that are always of one size: the u32 of bpf_check_mtu,
// the long of bpf_strtol and bpf_strtoul, and a struct bpf_dynptr.
var helperFixedOutputs = map[helperOutput]int64{
	{asm.FnCheckMtu, asm.R3}:             4,
	{asm.FnStrtol, asm.R4}:               8,
	{asm.FnStrtoul, asm.R4}:              8,
	{asm.FnRingbufReserveDynptr, asm.R4}: 16,
	{asm.FnDynptrFromMem, asm.R4}:        16,
	{asm.FnRingbufSubmitDynptr, asm.R1}:  16,
	{asm.FnRingbufDiscardDynptr, asm.R1}: 16,
}

// helperOutput is one argument of one helper.
type helperOutput struct {
	fn  asm.BuiltinFunc
	arg asm.Register
}

// outputSize is helperOutputSize, and for the value that bpf_map_peek_elem or
// bpf_map_pop_elem writes, the value size of the queue or stack map.
func (f *pluginFlow) outputSize(in *asm.Instruction, r asm.Register, st *flowState) int64 {
	size := helperOutputSize(in, r, st)
	if size >= 0 || r != asm.R2 || !in.IsBuiltinCall() {
		return size
	}
	switch asm.BuiltinFunc(in.Constant) {
	case asm.FnMapPeekElem, asm.FnMapPopElem:
		return f.queueValueSize(st.regs[asm.R1])
	}
	return size
}

// queueValueSize returns the largest value size of the queue and stack maps
// that the map argument m may be, or -1 when that is not known. A pointer with
// the bit of a map-in-map is one of its inner maps. The kernel refuses a peek
// or pop on any other type, and a Bloom filter's peek only reads.
func (f *pluginFlow) queueValueSize(m origin) int64 {
	if m.unknown() || m.maps == 0 || f.coll == nil {
		return -1
	}
	size := int64(-1)
	for _, name := range f.mapNames(m) {
		spec := f.coll.Maps[name]
		if spec != nil && (spec.Type == ebpf.ArrayOfMaps || spec.Type == ebpf.HashOfMaps) {
			spec = spec.InnerMap
		}
		if spec == nil {
			return -1
		}
		if spec.Type != ebpf.Queue && spec.Type != ebpf.Stack {
			continue
		}
		if spec.ValueSize == 0 {
			return -1 // not given, and no map the kernel creates
		}
		size = max(size, int64(spec.ValueSize))
	}
	return size
}

// helperOutputSize returns how many bytes the helper call in writes through
// argument r, or -1 when that is not known: its length argument is not a
// constant, or the helper has none.
func helperOutputSize(in *asm.Instruction, r asm.Register, st *flowState) int64 {
	if !in.IsBuiltinCall() {
		return -1
	}
	if size, fixed := helperFixedOutputs[helperOutput{asm.BuiltinFunc(in.Constant), r}]; fixed {
		return size
	}
	if !helperSizedArgs[asm.BuiltinFunc(in.Constant)].has(r) {
		return -1
	}
	if size := st.regs[r+1]; size.isNumber() && size.num >= 0 {
		return size.num
	}
	return -1
}

// has reports whether the set contains argument register r (R1..R5).
func (a helperArgs) has(r asm.Register) bool {
	return r >= asm.R1 && r <= asm.R5 && a&(1<<(r-asm.R1)) != 0
}

// helperWrittenArgs lists, for the helpers an XDP program can call, the
// arguments through which the helper writes: an output buffer, an object it
// changes in place (a timer, a lock), or the map a map helper mutates. The
// other positions are scalars, the context, callbacks, and memory the helper
// only reads, so a pointer into a read-only map may stand there.
//
// The positions come from what the helper does, not from the argument type the
// verifier checks. Up to Linux 6.18 bpf_fib_lookup, bpf_snprintf and
// bpf_snprintf_btf declare the memory they write as memory they read, and so do
// bpf_check_mtu, bpf_strtol and bpf_strtoul on 6.6, so the kernel does not
// refuse a value of a BPF_F_RDONLY_PROG map there.
//
// A map argument counts as written where the helper adds, takes or deletes
// what the map holds: the map helpers, the local storage helpers (a get may
// create the entry), and the ring and perf buffers.
//
// bpf_map_peek_elem only reads its value argument when the map is a Bloom
// filter (onlyQueries).
//
// A helper that is not listed counts as writing through all five
// (writtenArgs), so a helper added to the kernel stays refused with a pointer
// into a read-only map until it is listed here.
var helperWrittenArgs = map[asm.BuiltinFunc]helperArgs{
	asm.FnMapLookupElem:       argsNone,
	asm.FnMapLookupPercpuElem: argsNone,
	asm.FnMapUpdateElem:       argR1,
	asm.FnMapDeleteElem:       argR1,
	asm.FnMapPushElem:         argR1,
	asm.FnMapPopElem:          argR1 | argR2,
	asm.FnMapPeekElem:         argR2,
	// The callback gets a pointer to each value of the map in R1, and the
	// analysis checks what it writes through it (callbackCall).
	asm.FnForEachMapElem: argsNone,
	asm.FnTailCall:       argsNone,

	asm.FnXdpAdjustHead:  argsNone,
	asm.FnXdpAdjustTail:  argsNone,
	asm.FnXdpGetBuffLen:  argsNone,
	asm.FnXdpLoadBytes:   argR3,
	asm.FnXdpStoreBytes:  argsNone,
	asm.FnFibLookup:      argR2,
	asm.FnCheckMtu:       argR3,
	asm.FnCsumDiff:       argsNone,
	asm.FnGetNetnsCookie: argsNone,

	asm.FnSkLookupTcp:              argsNone,
	asm.FnSkLookupUdp:              argsNone,
	asm.FnSkcLookupTcp:             argsNone,
	asm.FnSkRelease:                argsNone,
	asm.FnSkcToTcp6Sock:            argsNone,
	asm.FnSkcToTcpSock:             argsNone,
	asm.FnSkcToTcpTimewaitSock:     argsNone,
	asm.FnSkcToTcpRequestSock:      argsNone,
	asm.FnSkcToUdp6Sock:            argsNone,
	asm.FnSkcToUnixSock:            argsNone,
	asm.FnSkcToMptcpSock:           argsNone,
	asm.FnTcpCheckSyncookie:        argsNone,
	asm.FnTcpGenSyncookie:          argsNone,
	asm.FnTcpRawGenSyncookieIpv4:   argsNone,
	asm.FnTcpRawGenSyncookieIpv6:   argsNone,
	asm.FnTcpRawCheckSyncookieIpv4: argsNone,
	asm.FnTcpRawCheckSyncookieIpv6: argsNone,

	asm.FnKtimeGetNs:                 argsNone,
	asm.FnKtimeGetBootNs:             argsNone,
	asm.FnKtimeGetCoarseNs:           argsNone,
	asm.FnKtimeGetTaiNs:              argsNone,
	asm.FnJiffies64:                  argsNone,
	asm.FnGetPrandomU32:              argsNone,
	asm.FnGetSmpProcessorId:          argsNone,
	asm.FnGetNumaNodeId:              argsNone,
	asm.FnGetCurrentPidTgid:          argsNone,
	asm.FnGetCurrentUidGid:           argsNone,
	asm.FnGetCurrentCgroupId:         argsNone,
	asm.FnGetCurrentAncestorCgroupId: argsNone,
	asm.FnGetCurrentTask:             argsNone,
	asm.FnGetCurrentTaskBtf:          argsNone,
	asm.FnGetCurrentComm:             argR1,
	asm.FnGetNsCurrentPidTgid:        argR3,
	asm.FnGetCgroupClassid:           argsNone,
	asm.FnCurrentTaskUnderCgroup:     argsNone,
	asm.FnGetTaskStack:               argR2,
	asm.FnGetBranchSnapshot:          argR1,
	asm.FnFindVma:                    argsNone,
	asm.FnSendSignal:                 argsNone,
	asm.FnSendSignalThread:           argsNone,
	asm.FnTaskPtRegs:                 argsNone,
	asm.FnTaskStorageGet:             argR1,
	asm.FnTaskStorageDelete:          argR1,
	asm.FnCgrpStorageGet:             argR1,
	asm.FnCgrpStorageDelete:          argR1,
	asm.FnPerCpuPtr:                  argsNone,
	asm.FnThisCpuPtr:                 argsNone,
	asm.FnLoop:                       argsNone,

	asm.FnTracePrintk:        argsNone,
	asm.FnTraceVprintk:       argsNone,
	asm.FnSnprintf:           argR1,
	asm.FnSnprintfBtf:        argR1,
	asm.FnStrncmp:            argsNone,
	asm.FnStrtol:             argR4,
	asm.FnStrtoul:            argR4,
	asm.FnProbeReadKernel:    argR1,
	asm.FnProbeReadKernelStr: argR1,
	asm.FnProbeReadUser:      argR1,
	asm.FnProbeReadUserStr:   argR1,

	asm.FnPerfEventOutput:      argR2,
	asm.FnPerfEventRead:        argsNone,
	asm.FnPerfEventReadValue:   argR3,
	asm.FnRingbufOutput:        argR1,
	asm.FnRingbufReserve:       argR1,
	asm.FnRingbufSubmit:        argsNone,
	asm.FnRingbufDiscard:       argsNone,
	asm.FnRingbufQuery:         argsNone,
	asm.FnRingbufReserveDynptr: argR1 | argR4,
	asm.FnRingbufSubmitDynptr:  argR1,
	asm.FnRingbufDiscardDynptr: argR1,
	asm.FnUserRingbufDrain:     argR1,

	// A dynptr over a map value is a second way to write that value, so the
	// memory behind it counts as written.
	asm.FnDynptrFromMem: argR1 | argR4,
	asm.FnDynptrRead:    argR1,
	asm.FnDynptrWrite:   argsNone,
	asm.FnDynptrData:    argsNone,

	asm.FnTimerInit:        argR1,
	asm.FnTimerSetCallback: argR1,
	asm.FnTimerStart:       argR1,
	asm.FnTimerCancel:      argR1,
	asm.FnSpinLock:         argR1,
	asm.FnSpinUnlock:       argR1,
	asm.FnKptrXchg:         argR1,
}

// writtenArgs returns the arguments through which the call in may write.
// A call to another BPF function writes nothing by itself: its body is
// scanned. A kfunc can write through any argument it has (kfuncArgs). listed is
// false for a kfunc and for a helper that is not in helperWrittenArgs.
func (f *pluginFlow) writtenArgs(in asm.Instruction) (args helperArgs, listed bool) {
	if in.IsFunctionCall() {
		return argsNone, true
	}
	if in.IsKfuncCall() {
		return kfuncArgs(f.kfuncPrototype(in.Reference())), false
	}
	if in.IsBuiltinCall() {
		if args, ok := helperWrittenArgs[asm.BuiltinFunc(in.Constant)]; ok {
			return args, true
		}
	}
	return argsAll, false
}

// onlyQueries reports whether the call in is a bpf_map_peek_elem on a Bloom
// filter, which reads the value it is given and looks for it. mapNames are the
// maps that R1 may be.
func onlyQueries(in asm.Instruction, coll *ebpf.CollectionSpec, mapNames []string) bool {
	if coll == nil || !in.IsBuiltinCall() || asm.BuiltinFunc(in.Constant) != asm.FnMapPeekElem {
		return false
	}
	for _, name := range mapNames {
		if !isBloomFilter(coll.Maps[name]) {
			return false
		}
	}
	return len(mapNames) > 0
}

// peeksSomeBloomFilter reports whether the call in is a bpf_map_peek_elem whose
// map, one of mapNames, may be a Bloom filter.
func peeksSomeBloomFilter(in asm.Instruction, coll *ebpf.CollectionSpec, mapNames []string) bool {
	if coll == nil || !in.IsBuiltinCall() || asm.BuiltinFunc(in.Constant) != asm.FnMapPeekElem {
		return false
	}
	return slices.ContainsFunc(mapNames, func(name string) bool { return isBloomFilter(coll.Maps[name]) })
}

// isBloomFilter reports whether spec is a Bloom filter or a map of them, whose
// lookup returns one under the outer map's name. The kernel refuses a peek on
// the outer map itself.
func isBloomFilter(spec *ebpf.MapSpec) bool {
	if spec != nil && (spec.Type == ebpf.ArrayOfMaps || spec.Type == ebpf.HashOfMaps) {
		spec = spec.InnerMap
	}
	return spec != nil && spec.Type == ebpf.BloomFilter
}

// kfuncPrototype returns the prototype of the kfunc name, which the loader
// compares with the kernel's, or nil when there is none. The prototypes are
// collected at the first call of an analysis, not looked up by name each
// time: a lookup goes over every type whose name is the same up to its last
// "___", and a program can call a different flavour of one name at every
// instruction.
func (f *pluginFlow) kfuncPrototype(name string) *btf.FuncProto {
	if f.coll == nil || f.coll.Types == nil || name == "" {
		return nil
	}
	if f.kfuncs == nil {
		f.kfuncs = kfuncPrototypes(f.coll.Types)
	}
	return f.kfuncs[name]
}

// kfuncPrototypes returns, by name, the prototype of each kfunc declared in
// .ksyms. The loader takes a call to one of these names for a kfunc call and
// checks that function against the kernel's; it leaves any other call as it
// is, and a function of that name elsewhere in the BTF says nothing about
// it. A name declared twice has none.
func kfuncPrototypes(types *btf.Spec) map[string]*btf.FuncProto {
	protos := make(map[string]*btf.FuncProto)
	var ksyms *btf.Datasec
	if types.TypeByName(".ksyms", &ksyms) != nil {
		return protos
	}
	for _, v := range ksyms.Vars {
		fn, ok := v.Type.(*btf.Func)
		if !ok {
			continue
		}
		if _, twice := protos[fn.Name]; twice {
			protos[fn.Name] = nil
			continue
		}
		protos[fn.Name], _ = fn.Type.(*btf.FuncProto)
	}
	return protos
}

// kfuncReturnsNumber reports whether the kfunc of prototype proto returns a
// number or nothing, and not a pointer.
func kfuncReturnsNumber(proto *btf.FuncProto) bool {
	if proto == nil {
		return false
	}
	switch btf.UnderlyingType(proto.Return).(type) {
	case *btf.Int, *btf.Enum, *btf.Void:
		return true
	}
	return false
}

// kfuncArgs returns the registers that hold the arguments of a kfunc, by its
// prototype proto. The others hold whatever the program last had there: clang
// leaves a function's own arguments in place until it needs the registers.
// Without a prototype all five count.
func kfuncArgs(proto *btf.FuncProto) helperArgs {
	if proto == nil {
		return argsAll
	}
	args, next := argsNone, asm.R1
	for _, param := range proto.Params {
		size, err := btf.Sizeof(param.Type)
		if err != nil || size > 8 || next > asm.R5 {
			return argsAll
		}
		args |= 1 << (next - asm.R1)
		next++
	}
	return args
}

// helperReturnsPointer lists the helpers whose prototype returns a pointer
// (RET_PTR_TO_*). Every other helper up to bpf_cgrp_storage_delete, the last
// one the kernel added, returns a number or nothing.
var helperReturnsPointer = map[asm.BuiltinFunc]bool{
	asm.FnMapLookupElem: true, asm.FnMapLookupPercpuElem: true, asm.FnGetLocalStorage: true,
	asm.FnRingbufReserve: true, asm.FnDynptrData: true, asm.FnKptrXchg: true,
	asm.FnSkLookupTcp: true, asm.FnSkLookupUdp: true, asm.FnSkcLookupTcp: true,
	asm.FnSkFullsock: true, asm.FnTcpSock: true, asm.FnGetListenerSock: true, asm.FnSockFromFile: true,
	asm.FnSkcToTcp6Sock: true, asm.FnSkcToTcpSock: true, asm.FnSkcToTcpTimewaitSock: true,
	asm.FnSkcToTcpRequestSock: true, asm.FnSkcToUdp6Sock: true, asm.FnSkcToUnixSock: true,
	asm.FnSkcToMptcpSock: true,
	asm.FnSkStorageGet:   true, asm.FnTaskStorageGet: true, asm.FnInodeStorageGet: true, asm.FnCgrpStorageGet: true,
	asm.FnPerCpuPtr: true, asm.FnThisCpuPtr: true, asm.FnGetCurrentTaskBtf: true, asm.FnTaskPtRegs: true,
}
