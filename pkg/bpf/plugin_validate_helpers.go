package bpf

import (
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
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
// bpf_map_peek_elem only reads its value argument when the map is a Bloom
// filter. The type of the map is not looked at here, so such a query needs a
// copy of the value on the stack.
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
	asm.FnForEachMapElem:      argsNone,
	asm.FnTailCall:            argsNone,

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
	asm.FnTaskPtRegs:                 argsNone,
	asm.FnTaskStorageGet:             argsNone,
	asm.FnTaskStorageDelete:          argsNone,
	asm.FnCgrpStorageGet:             argsNone,
	asm.FnCgrpStorageDelete:          argsNone,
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

	asm.FnPerfEventOutput:      argsNone,
	asm.FnPerfEventReadValue:   argR3,
	asm.FnRingbufOutput:        argsNone,
	asm.FnRingbufReserve:       argsNone,
	asm.FnRingbufSubmit:        argsNone,
	asm.FnRingbufDiscard:       argsNone,
	asm.FnRingbufQuery:         argsNone,
	asm.FnRingbufReserveDynptr: argR4,
	asm.FnRingbufSubmitDynptr:  argR1,
	asm.FnRingbufDiscardDynptr: argR1,
	asm.FnUserRingbufDrain:     argsNone,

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
func writtenArgs(in asm.Instruction, types *btf.Spec) (args helperArgs, listed bool) {
	if in.IsFunctionCall() {
		return argsNone, true
	}
	if in.IsKfuncCall() {
		return kfuncArgs(in.Reference(), types), false
	}
	if in.IsBuiltinCall() {
		if args, ok := helperWrittenArgs[asm.BuiltinFunc(in.Constant)]; ok {
			return args, true
		}
	}
	return argsAll, false
}

// kfuncArgs returns the registers that hold the arguments of the kfunc name, by
// the prototype in the plugin's BTF, which the loader compares with the
// kernel's. The others hold whatever the program last had there: clang leaves
// a function's own arguments in place until it needs the registers. Without a
// prototype all five count.
func kfuncArgs(name string, types *btf.Spec) helperArgs {
	if types == nil || name == "" {
		return argsAll
	}
	var fn *btf.Func
	if err := types.TypeByName(name, &fn); err != nil {
		return argsAll
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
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
