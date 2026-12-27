package bpf

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// ErrPluginROWrite is the sentinel returned (wrapped via fmt.Errorf("%w"))
// by the validator when a plugin writes to a vinbero shared RO map or to
// a map pointer that cannot be statically resolved. Callers (notably the
// daemon's PluginRegister) use errors.Is to decide whether the staged
// warn-only rollout applies; CLI shift-left always rejects.
var ErrPluginROWrite = errors.New("plugin RO map write")

// ErrPluginIntegrityMapWrite is returned when a plugin writes to a map the
// dispatch and scope integrity depend on: the per-CPU tail-call context,
// the SID aux table, or the SID function table. Unlike ErrPluginROWrite it
// is NOT warn-downgradable -- a plugin that can write these maps can forge
// the action a built-in reads to gate a plugin-owned aux (defeating the
// aux discriminator) or install a SID function outside its scope, so no
// deployment may run such a plugin regardless of ro_enforce. No legitimate
// plugin ever writes them.
var ErrPluginIntegrityMapWrite = errors.New("plugin integrity map write")

// integrityMapNames are the shared RO maps whose plugin-write must be fatal
// even under ro_enforce=warn, because the dispatch/aux/scope machinery
// trusts their contents: the tail-call context carries the SID action the
// aux discriminator reads, the aux table holds behavior parameters, and the
// SID function table maps SIDs to actions. A plugin that writes any of them
// forges the scope. The PROG_ARRAYs are included so a plugin cannot swap
// the program a slot dispatches to.
var integrityMapNames = map[string]struct{}{
	"fdb_map":               {},
	"bd_peer_map":           {},
	"bd_peer_reverse_map":   {},
	"esi_peer_map":          {}, // RT4 split-horizon membership is host-only.
	"mup_uplink_v4_map":     {},
	"mup_uplink_v6_map":     {},
	"tailcall_ctx_map":      {},
	"sid_aux_map":           {},
	"sid_function_map":      {},
	"sr_policy_map":         {}, // Steering of every route on a policy.
	MapNameSidEndpointProgs: {},
	MapNameHeadendV4Progs:   {},
	MapNameHeadendV6Progs:   {},
	MapNameHeadendL2Progs:   {},
}

// SymTailcallEpilogue is the BPF subprogram every plugin must call before
// returning an XDP action so per-action stats are recorded.
const SymTailcallEpilogue = "tailcall_epilogue"

// ROEnforceMode selects how the asm-level RO-write violation is surfaced.
// The validator itself always returns the violation as an error; the mode
// is consumed by callers (typically PluginRegister) to decide whether to
// reject the request or just log a warning. CLI shift-left uses the
// returned error directly and ignores the mode.
type ROEnforceMode int

const (
	// ROEnforceWarn is the default: the violation is logged but the
	// register/load proceeds. Used during the staged rollout so existing
	// plugins keep working while ops watches the warn audit log.
	ROEnforceWarn ROEnforceMode = iota
	// ROEnforceEnforce hard-rejects the register call. CLI's `plugin
	// validate` is always effectively in this mode regardless of config.
	ROEnforceEnforce
)

// String renders the mode as the same token accepted by ParseROEnforceMode
// so logs and config dumps stay reversible.
func (m ROEnforceMode) String() string {
	switch m {
	case ROEnforceEnforce:
		return "enforce"
	default:
		return "warn"
	}
}

// ParseROEnforceMode converts a config string into a mode. Empty / "warn"
// map to warn-only; "enforce" maps to hard-reject. Anything else is a
// config error so typos don't silently downgrade the policy.
func ParseROEnforceMode(s string) (ROEnforceMode, error) {
	switch s {
	case "", "warn":
		return ROEnforceWarn, nil
	case "enforce":
		return ROEnforceEnforce, nil
	default:
		return 0, fmt.Errorf("invalid ro_enforce: %q (expected 'warn' or 'enforce')", s)
	}
}

// ValidTailCallMaps lists the vinbero-managed PROG_ARRAYs a plugin is allowed
// to bpf_tail_call into. Dispatching back to a vinbero PROG_ARRAY is how a
// plugin hands control to another validated slot; tail-calling into a plugin-
// owned map would escape the validation boundary. Which of them a program may
// use depends on the slot it is registered in (tailCallMapsFor).
var ValidTailCallMaps = []string{
	MapNameSidEndpointProgs,
	MapNameHeadendV4Progs,
	MapNameHeadendV6Progs,
	MapNameHeadendL2Progs,
}

// ForbiddenHelpers names BPF helpers whose direct use from a plugin would
// bypass vinbero's dispatch/stats/ownership invariants. Packet-level redirect
// decisions must flow through the epilogue or a vinbero PROG_ARRAY.
// bpf_xdp_adjust_meta belongs here because XDP metadata is a redirect decision
// too: the tc ingress program of the port sends a packet where its metadata
// says (src/core/decap_meta.h, src/l2vpn/bum_meta.h), and the front door
// replaces what a frame arrives with by 4 bytes of its own before a plugin
// runs (src/core/xdp_meta.h), too short for that decision, so a plugin that
// could make room for metadata could write it itself.
var ForbiddenHelpers = map[asm.BuiltinFunc]string{
	asm.FnRedirect:      "bpf_redirect",
	asm.FnRedirectMap:   "bpf_redirect_map",
	asm.FnRedirectNeigh: "bpf_redirect_neigh",
	asm.FnRedirectPeer:  "bpf_redirect_peer",
	asm.FnXdpOutput:     "bpf_xdp_output",
	asm.FnXdpAdjustMeta: "bpf_xdp_adjust_meta (the tc ingress program redirects by XDP metadata)",
}

// ExitProximityWindow is how many instructions validator will scan backwards
// from each exit to look for a tailcall_epilogue call or bpf_tail_call. Chosen
// to cover clang's typical register-restore prologue between the call and the
// exit while staying cheap enough to run on every plugin.
const ExitProximityWindow = 64

// ValidatePluginProgram enforces the plugin contract:
//
//  1. The program type must be XDP. The section it comes from (no
//     xdp.frags, xdp/devmap or xdp/cpumap) is checked by
//     ValidatePluginForSlot (resolveProgramType), not here.
//  2. The program either references tailcall_epilogue (leaf) or
//     bpf_tail_calls into one of ValidTailCallMaps (handoff). Programs
//     that do neither are rejected.
//  3. bpf_tail_call into any other map is rejected, and so is a program
//     that tail-calls into endpoint and headend arrays both.
//     ValidatePluginForSlot narrows this to the arrays of the slot's kind.
//  4. Forbidden helpers (ForbiddenHelpers) are rejected — they let a plugin
//     bypass vinbero dispatch. Kfunc calls are allowed; restrict specific
//     kfuncs by extending the denylist if a concrete abuse emerges.
//  5. Every exit instruction must be preceded, within ExitProximityWindow
//     instructions, by a tailcall_epilogue call or a vinbero PROG_ARRAY
//     tail-call. This is a rough check by distance: a return that skips
//     the epilogue passes when another path's call is laid out near it.
//     Only VINBERO_PLUGIN, whose single exit goes through the epilogue,
//     guarantees that every packet is counted.
//  6. Stores into vinbero shared read-only maps are rejected (the
//     RO-enforce). roMaps == nil disables the check; production callers
//     pass SharedReadOnlyMapNamesSet().
//
// Without the collection it cannot tell a Bloom filter or how many arguments
// a kfunc has, so it refuses a bpf_map_peek_elem whose value is in a read-only
// map, and a kfunc call while any of R1-R5 points into one, an argument or
// not. ValidatePluginCollection knows both.
func ValidatePluginProgram(spec *ebpf.ProgramSpec, roMaps map[string]struct{}) error {
	return validatePluginProgram(spec, nil, "", roMaps)
}

// validatePluginProgram is ValidatePluginProgram for a program of the ELF coll,
// which can be nil, registered into a slot of mapType; "" means that the slot
// is not known.
func validatePluginProgram(spec *ebpf.ProgramSpec, coll *ebpf.CollectionSpec, mapType string, roMaps map[string]struct{}) error {
	if spec == nil {
		return fmt.Errorf("plugin ProgramSpec is nil")
	}
	if spec.Type != ebpf.XDP {
		return fmt.Errorf(
			"plugin program %q must be SEC(\"xdp\") (got type %s)",
			spec.Name, spec.Type,
		)
	}
	allowed, err := tailCallMapsFor(mapType)
	if err != nil {
		return err
	}

	hasEpilogue := slices.Contains(spec.Instructions.FunctionReferences(), SymTailcallEpilogue)

	var forbiddenHits []string
	for _, ins := range spec.Instructions {
		if ins.IsBuiltinCall() {
			if name, bad := ForbiddenHelpers[asm.BuiltinFunc(ins.Constant)]; bad {
				forbiddenHits = append(forbiddenHits, name)
			}
		}
	}
	if len(forbiddenHits) > 0 {
		return fmt.Errorf(
			"plugin program %q calls forbidden helper(s) %v; a plugin does not pick the "+
				"egress itself: return XDP_PASS, XDP_TX or XDP_DROP through tailcall_epilogue, "+
				"or tail-call into a vinbero PROG_ARRAY whose built-in forwards the packet",
			spec.Name, forbiddenHits,
		)
	}

	flow, err := analyzePluginFlow(spec.Instructions, coll)
	if err != nil {
		return fmt.Errorf("plugin program %q cannot be checked: %w", spec.Name, err)
	}
	foreignTailCalls, targets := checkTailCalls(flow, allowed)
	if len(foreignTailCalls) > 0 {
		return fmt.Errorf(
			"plugin program %q calls bpf_tail_call with unauthorized map(s) %v "+
				"(a plugin%s may only tail-call into: %s); "+
				"use a static reference such as `&%s`, or return via tailcall_epilogue. "+
				"\"(dynamic)\" means R2 is not a known map on every path to the call%s",
			spec.Name, foreignTailCalls, inSlotOf(mapType), strings.Join(allowed, ", "), ownTailCallMap(mapType, allowed),
			sharedPickHint(foreignTailCalls),
		)
	}
	if err := checkOneTailCallKind(spec, targets); err != nil {
		return err
	}

	if !hasEpilogue && len(targets) == 0 {
		return fmt.Errorf(
			"plugin program %q neither calls %s nor tail-calls into a vinbero "+
				"PROG_ARRAY; write `return tailcall_epilogue(ctx, action);` at every exit, "+
				"or bpf_tail_call into one of (%s)",
			spec.Name, SymTailcallEpilogue, strings.Join(allowed, ", "),
		)
	}

	if err := checkExitProximity(spec); err != nil {
		return err
	}

	// RO-write is run by ValidatePluginCollection AFTER the always-fatal
	// validators, not from inside this function, so warn-mode callers
	// (PluginRegister with ro_enforce=warn) can downgrade just that one
	// error without skipping the rest of the validator. Keeping the
	// parameter here for callers that still want the bundled behaviour
	// (notably tests under pkg/bpf that exercise the asm-level enforcer
	// without going through ValidatePluginCollection).
	if roMaps != nil {
		if err := checkROWrites(spec, coll, roMaps); err != nil {
			return err
		}
	}

	return nil
}

// ownTailCallMap is the PROG_ARRAY the error suggests to a plugin of a slot of
// mapType: the slot's own, which reads the packet the way the plugin got it.
func ownTailCallMap(mapType string, allowed []string) string {
	if own := mapType + "_progs"; slices.Contains(allowed, own) {
		return own
	}
	return allowed[0]
}

// inSlotOf names the slot kind for an error message.
func inSlotOf(mapType string) string {
	if mapType == "" {
		return ""
	}
	return " in a slot of type " + mapType
}

// checkTailCalls resolves the map (R2) of every bpf_tail_call in the program,
// its subprograms included. A call is valid when every path brings a map of
// allowed to it, and targets lists those maps. Otherwise foreign names the maps
// that are not allowed, or "(dynamic)" when R2 may be something that is not a
// known map.
func checkTailCalls(flow *pluginFlow, allowed []string) (foreign, targets []string) {
	add := func(list []string, name string) []string {
		if slices.Contains(list, name) {
			return list
		}
		return append(list, name)
	}
	flow.visit(func(_ int, in asm.Instruction, st *flowState, _ bool) {
		if !isBpfTailCall(in) {
			return
		}
		target := st.regs[asm.R2]
		for _, name := range flow.mapNames(target) {
			if slices.Contains(allowed, name) {
				targets = add(targets, name)
			} else {
				foreign = add(foreign, name)
			}
		}
		if target.maps == 0 || target.stack != noStack || target.unknown() {
			foreign = add(foreign, "(dynamic)")
		}
	})
	return foreign, targets
}

// ValidatePluginCollection is ValidatePluginForSlot for a slot that is not
// known. It cannot tell whether the arrays the program tail-calls into are
// those of the slot it will be registered in.
func ValidatePluginCollection(spec *ebpf.CollectionSpec, program string, roMaps map[string]struct{}) (*ebpf.ProgramSpec, error) {
	return ValidatePluginForSlot(spec, program, "", roMaps)
}

// ValidatePluginForSlot locates the named program in spec and enforces the
// plugin contract on it for a slot of mapType (PluginRegistrableMapTypes).
// Used by the server, the CLI, and the SDK to keep the lookup/validation flow
// consistent.
//
// Check order is intentional. Before the steps, mapType must be "" or a
// registrable map type and the ELF must have the program. Then:
//  1. resolveProgramType     — the ELF declares a plain XDP program
//  2. validatePluginMapKinds — the ELF's maps are of types plugins may use
//  3. validatePluginMapContents — no `.values` for a shared map, and none
//     that refer to an unregistered program or a shared map
//  4. validatePluginMapTypes — BTF map types match shared-map declarations
//  5. validatePluginAuxType  — <program>_aux fits SidAuxPluginRawMax and
//     its layout is sound
//  6. checkMapReferences     — maps are loaded by name, from the ELF's own
//     declarations
//  7. validatePluginProgram  — epilogue/tail-call, forbidden helpers, exit
//     proximity (called with roMaps==nil so RO-write runs separately below)
//  8. checkROWrites          — only step that may be warn-downgraded
//
// Steps 1-7 always fatal. Step 8 returns ErrPluginROWrite, which a caller
// running under ro_enforce=warn may choose to log instead of reject, unless
// the error is an ErrPluginIntegrityMapWrite as well; the
// returned ProgramSpec is non-nil in that case so the caller can proceed
// with the same target the strict path would have produced. Step 7 can also
// fail with an error that wraps neither, for a program the analysis cannot
// follow (an indirect jump, a function re-entered with a pointer into its own
// frame, a program over the kernel's limits or the analysis's work bound);
// that error is fatal too.
//
// roMaps == nil skips step 8 entirely (used by tests / callers that have
// no shared-map context). Production callers pass SharedReadOnlyMapNamesSet().
func ValidatePluginForSlot(spec *ebpf.CollectionSpec, program, mapType string, roMaps map[string]struct{}) (*ebpf.ProgramSpec, error) {
	if spec == nil {
		return nil, fmt.Errorf("plugin CollectionSpec is nil")
	}
	if _, err := tailCallMapsFor(mapType); err != nil {
		return nil, err
	}
	target, ok := spec.Programs[program]
	if !ok {
		return nil, fmt.Errorf("program %q not found in ELF; available: %v",
			program, slices.Sorted(maps.Keys(spec.Programs)))
	}
	if err := resolveProgramType(target); err != nil {
		return nil, err
	}
	if err := validatePluginMapKinds(spec); err != nil {
		return nil, err
	}

	// Run mandatory (always-fatal) checks first so the warn-eligible
	// RO-write check below runs LAST. Otherwise a caller that swallows
	// ErrPluginROWrite in warn mode would also be implicitly swallowing
	// any map-type or aux-size violation that came in alongside it,
	// because the early return from ValidatePluginProgram would short-
	// circuit the rest of the pipeline.
	if err := validatePluginMapContents(spec, program); err != nil {
		return nil, err
	}
	if err := validatePluginMapTypes(spec); err != nil {
		return nil, err
	}
	if err := validatePluginAuxType(spec, program); err != nil {
		return nil, err
	}
	if err := checkMapReferences(spec, target); err != nil {
		return nil, err
	}
	if err := validatePluginProgram(target, spec, mapType, nil); err != nil {
		return nil, err
	}

	// RO-write is intentionally split out: it is the only validator
	// failure mode that may be downgraded to a warn-only log under
	// settings.validate.ro_enforce=warn. Returning the target spec
	// alongside the error lets warn-mode callers proceed with the same
	// program ref the strict path would have produced.
	if roMaps != nil {
		if err := checkROWrites(target, spec, roMaps); err != nil {
			return target, err
		}
	}
	return target, nil
}

// validatePluginAuxType rejects plugin aux structs that would not fit in the
// plugin_raw variant of sid_aux_entry, or that the JSON encoder could not walk
// safely (ValidatePluginAuxLayout). The anchor is VINBERO_PLUGIN_AUX_TYPE,
// which emits a `<program>_aux` BTF struct; plugins without the anchor pass
// through untouched (they are limited to the plugin_aux_raw hex path, where
// the 256-byte cap is enforced at the RPC layer instead).
func validatePluginAuxType(spec *ebpf.CollectionSpec, program string) error {
	// Plugins compiled without BTF (e.g. -g omitted) cannot be size-checked
	// here. They lose the json payload path (encodePluginAuxJSON requires the
	// aux type) but the raw path still enforces the 256-byte cap, so skipping
	// is safe.
	if spec.Types == nil {
		return nil
	}
	var t *btf.Struct
	if err := spec.Types.TypeByName(program+"_aux", &t); err != nil {
		// No anchor → plugin opted out of typed aux. Same fallback as above.
		if errors.Is(err, btf.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("failed to look up %s_aux BTF type: %w", program, err)
	}
	size, err := btf.Sizeof(t)
	if err != nil {
		return fmt.Errorf("cannot determine size of %s_aux: %w", program, err)
	}
	if size > SidAuxPluginRawMax {
		return fmt.Errorf(
			"plugin aux type %s_aux size %d exceeds SidAuxPluginRawMax (%d); "+
				"reduce struct size or split state across multiple SID entries",
			program, size, SidAuxPluginRawMax,
		)
	}
	if err := ValidatePluginAuxLayout(t); err != nil {
		return fmt.Errorf("plugin aux type %s_aux: %w", program, err)
	}
	return nil
}

// isBpfTailCall reports whether ins is a BPF_CALL to the tail_call helper.
func isBpfTailCall(ins asm.Instruction) bool {
	return ins.IsBuiltinCall() && ins.Constant == int64(asm.FnTailCall)
}

// loadAcqAtomicOp is the AtomicOp value encoded by BPF_LOAD_ACQ. cilium's
// loadAcquire constant is package-private, so we reconstruct it once from
// the LoadAcquire constructor and compare in the hot path.
var loadAcqAtomicOp = asm.LoadAcquire(asm.R0, asm.R0, asm.DWord, 0).OpCode.AtomicOp()

// isMapWrite reports whether ins writes to memory through a register-based
// destination. Classic stores (BPF_ST/BPF_STX MemMode) and atomic RMW ops
// (BPF_STX | AtomicMode — Add/And/Or/Xor, the Fetch* variants, Xchg,
// CmpXchg, StoreRelease) are writes; BPF_LOAD_ACQ also encodes as
// StXClass | AtomicMode but is a load with acquire semantics, so it must
// not be flagged. Plain BPF_LDX (read) is excluded by class.
func isMapWrite(ins asm.Instruction) bool {
	cls := ins.OpCode.Class()
	switch cls {
	case asm.StClass:
		return true
	case asm.StXClass:
		if ins.OpCode.Mode() == asm.AtomicMode &&
			ins.OpCode.AtomicOp() == loadAcqAtomicOp {
			return false
		}
		return true
	}
	return false
}

// isMapMutateHelper reports whether a BPF helper writes the map passed as its
// first argument. These forge map state without a store instruction, so the
// RO-write scan checks them the same way it checks ST/STX. Read helpers
// (bpf_map_lookup_elem, bpf_map_peek_elem) are excluded: a plugin may read a
// shared RO map, only not write it.
func isMapMutateHelper(fn asm.BuiltinFunc) bool {
	switch fn {
	case asm.FnMapUpdateElem, asm.FnMapDeleteElem, asm.FnMapPushElem, asm.FnMapPopElem:
		return true
	}
	return false
}

// isStackStore reports whether the store targets the BPF stack frame
// (R10 / RFP). R10 is the read-only frame pointer; clang lowers C local
// variables (including the `struct foo key;` pattern feeding
// bpf_map_lookup_elem) to *(R10 + off) = ... stores. These are not map
// writes and must be excluded from the RO-write enforcer to avoid
// false-positives on every plugin that uses a stack-allocated key.
func isStackStore(ins asm.Instruction) bool {
	return ins.Dst == asm.RFP
}

// knownSubprogNames returns the set of subprogram names actually invoked
// from somewhere in ins via a BPF2BPF call. Cilium's ELF loader places
// per-symbol metadata on instructions wherever an ELF STT_FUNC sits,
// including symbols a malicious author injects mid-main. Trusting
// in.Symbol() == "" as the only "still in main" signal lets such a forged
// symbol terminate the scan early while the kernel verifier — which
// resolves subprogram boundaries from BPF2BPF call instructions, not
// symbol metadata — happily executes the writes that follow. Restricting
// the break trigger to names that something actually calls keeps the
// kernel and validator on the same view of what counts as a subprogram.
func knownSubprogNames(ins asm.Instructions) map[string]struct{} {
	names := ins.FunctionReferences()
	out := make(map[string]struct{}, len(names))
	for _, n := range names {
		out[n] = struct{}{}
	}
	return out
}

// roViolation describes one disallowed map write detected during static
// analysis. Aggregated across the program so a single error message can
// list every offender; mapName == "" means the target, of a store or of a
// helper's argument, could not be resolved to a static map reference.
type roViolation struct {
	insIdx  int
	mapName string
	// arg is the argument register a call writes the map through, and call
	// names what is called. arg is R0 for a store instruction.
	arg  asm.Register
	call string
	// changesMap marks the map argument of a helper such as
	// bpf_map_update_elem.
	changesMap bool
	// mixed marks a target that may also be memory other than the map.
	mixed bool
	// someBloom marks the value of a bpf_map_peek_elem whose map may be a
	// Bloom filter on one path and another map on another.
	someBloom bool
	// fatal marks a violation that must never be warn-downgraded: an
	// integrity-map write, or a main-body store whose target could not be
	// resolved (fail-closed, since a lost provenance cannot be proven to
	// miss an integrity map).
	fatal bool
}

// checkStore reports the read-only maps a store instruction may write, and in
// the entry body a store whose target may be something else than a known map or
// the stack.
func (c *roCheck) checkStore(idx int, in asm.Instruction, st *flowState, entryBody bool) {
	if !isMapWrite(in) || isStackStore(in) {
		return
	}
	target := st.reg(in.Dst)
	c.addROMaps(roViolation{insIdx: idx}, target)
	if entryBody && !target.resolved() {
		c.add(roViolation{insIdx: idx, fatal: true})
	}
}

// checkCall reports the maps a call writes through its arguments
// (writtenArgs): any read-only map, and in the entry body one that cannot be
// resolved. A map helper must resolve to a map. Another helper's argument may
// also be the stack, or a pointer that is known not to be into a map. What an
// unlisted helper or a kfunc does with an unresolved argument is not known, so
// only a read-only map counts there.
func (c *roCheck) checkCall(idx int, in asm.Instruction, st *flowState, entryBody bool) {
	if in.OpCode.JumpOp() != asm.Call {
		return
	}
	r1 := st.regs[asm.R1]
	if !r1.unknown() && onlyQueries(in, c.coll, c.flow.mapNames(r1)) {
		return
	}
	someBloom := peeksSomeBloomFilter(in, c.coll, c.flow.mapNames(r1))
	written, listed := c.flow.writtenArgs(in)
	mutates := in.IsBuiltinCall() && isMapMutateHelper(asm.BuiltinFunc(in.Constant))
	for r := asm.R1; r <= asm.R5; r++ {
		if !written.has(r) {
			continue
		}
		target := st.regs[r]
		at := roViolation{insIdx: idx, arg: r, call: callName(in), changesMap: mutates && r == asm.R1,
			someBloom: someBloom && r == asm.R2}
		c.addROMaps(at, target)
		if !entryBody || !listed {
			continue
		}
		if target.unknown() || at.changesMap && target.maps == 0 {
			at.fatal = true
			c.add(at)
		}
	}
}

// addROMaps adds the violation at for every read-only map target may point into.
func (c *roCheck) addROMaps(at roViolation, target origin) {
	names := c.flow.mapNames(target)
	at.mixed = len(names) > 1 || target.stack != noStack || target.flags&originOther != 0
	for _, name := range names {
		if _, ro := c.roMaps[name]; !ro {
			continue
		}
		at.mapName = name
		_, at.fatal = integrityMapNames[name]
		c.add(at)
	}
}

// callName names the callee of a helper or kfunc call for an error message.
func callName(in asm.Instruction) string {
	if in.IsBuiltinCall() {
		return helperCName(asm.BuiltinFunc(in.Constant))
	}
	if ref := in.Reference(); ref != "" {
		return "kfunc " + ref
	}
	return "a kfunc"
}

// mixedHint is what the error says about a pointer that may point into a
// read-only map or into other memory.
const mixedHint = "; the pointer may point there on one path or from one caller and elsewhere on another, " +
	"which the check does not tell apart: keep pointers into read-only maps in variables and " +
	"__noinline functions of their own (plugin-sdk.md)"

// someBloomHint is what the error says about the value of a bpf_map_peek_elem
// whose map may be a Bloom filter or another map.
const someBloomHint = "; its map may be a Bloom filter on one path and a map whose peek writes the value on another, " +
	"and the check does not pair the map with the value of each path: call bpf_map_peek_elem on each path " +
	"with its own map (plugin-sdk.md)"

// String describes the violation for the error the plugin author reads.
func (v roViolation) String() string {
	s := v.describe()
	if v.mixed {
		s += mixedHint
	}
	if v.someBloom {
		s += someBloomHint
	}
	return s
}

func (v roViolation) describe() string {
	switch {
	case v.mapName == "" && v.arg == asm.R0:
		return fmt.Sprintf(
			"instruction #%d: store target could not be resolved to a "+
				"known map; a plugin-owned RW map write resolves to its "+
				"map, so an unresolved store in the entry body is refused "+
				"fail-closed rather than assumed safe", v.insIdx)
	case v.mapName == "":
		return fmt.Sprintf(
			"instruction #%d: what %s writes through argument %s could not be "+
				"resolved, which in the entry body is refused fail-closed "+
				"rather than assumed safe", v.insIdx, v.call, v.arg)
	case v.arg == asm.R0:
		return fmt.Sprintf("instruction #%d: store into read-only map %q", v.insIdx, v.mapName)
	case v.changesMap:
		return fmt.Sprintf("instruction #%d: %s changes read-only map %q (argument %s)",
			v.insIdx, v.call, v.mapName, v.arg)
	default:
		return fmt.Sprintf(
			"instruction #%d: %s may write through argument %s, which points into read-only map %q; "+
				"give it memory of your own and copy what you need",
			v.insIdx, v.call, v.arg, v.mapName)
	}
}

// err describes the violations of the program specName.
func (c *roCheck) err(specName string) error {
	details := make([]string, 0, len(c.violations)+1)
	for _, v := range c.violations {
		details = append(details, v.String())
	}
	if more := c.count - len(c.violations); more > 0 {
		details = append(details, fmt.Sprintf("and %d more", more))
	}
	if c.fatal {
		return fmt.Errorf(
			"%w: %w: plugin program %q has %d disallowed map write(s); at least one targets a "+
				"dispatch/aux integrity map or an unresolved entry-body address, which no plugin may "+
				"write under any ro_enforce setting. Violations:\n  - %s",
			ErrPluginIntegrityMapWrite, ErrPluginROWrite, specName, c.count, strings.Join(details, "\n  - "),
		)
	}
	return fmt.Errorf(
		"%w: plugin program %q has %d disallowed map write(s); shared RO "+
			"maps are read-only from plugins (keep state in a map the plugin "+
			"declares itself). Violations:\n  - %s",
		ErrPluginROWrite, specName, c.count, strings.Join(details, "\n  - "),
	)
}

// maxListedViolations is how many violations an error describes. A program can
// have one for every instruction and map, and the error is logged and sent to
// the client.
const maxListedViolations = 32

// roCheck collects the violations of one program.
type roCheck struct {
	removeWritten bool
	flow          *pluginFlow
	coll          *ebpf.CollectionSpec // the ELF, or nil
	roMaps        map[string]struct{}

	violations []roViolation // the first maxListedViolations
	count      int           // all of them
	fatal      bool          // whether any of them is fatal
}

func (c *roCheck) add(v roViolation) {
	if c.removeWritten {
		if v.mapName == "" {
			clear(c.roMaps)
		} else {
			delete(c.roMaps, v.mapName)
		}
		return
	}
	c.count++
	c.fatal = c.fatal || v.fatal
	if len(c.violations) < maxListedViolations {
		c.violations = append(c.violations, v)
	}
}

// checkROWrites scans the program -- the entry body and every subprogram --
// for writes whose target is a vinbero shared RO map, or whose target cannot
// be statically resolved. The check is a no-op when roMaps is empty, for
// back-compat with callers that don't yet supply the set (notably tests).
//
// A write is a store instruction or a call that writes through one of its
// arguments (writtenArgs): bpf_map_update_elem on the map itself, and as well
// bpf_xdp_load_bytes or bpf_fib_lookup with a pointer into a map's value.
//
// Where a pointer may point comes from the dataflow analysis (pluginFlow),
// which follows moves, pointer arithmetic, map lookups, spills to the stack,
// BPF-to-BPF calls and their return values along every path. A write is
// flagged when any path can bring an RO map to it, wherever in the program it
// is. It may be a path the program never takes: a plugin must not let one
// pointer variable hold its own map on one branch and an RO map on the other
// and then write through it.
//
// A target that cannot be resolved is flagged fail-closed in the entry body
// (it cannot be proven to miss an integrity map) but not inside a subprogram:
// a packet is rewritten there, and a pointer a kfunc returned or a callback
// was given is not known to the analysis.
//
// coll is the ELF the program is from, or nil. It tells the prototype of a
// kfunc and which maps are Bloom filters.
func checkROWrites(spec *ebpf.ProgramSpec, coll *ebpf.CollectionSpec, roMaps map[string]struct{}) error {
	if len(roMaps) == 0 {
		return nil
	}
	flow, err := analyzePluginFlow(spec.Instructions, coll)
	if err != nil {
		return fmt.Errorf("plugin program %q cannot be checked: %w", spec.Name, err)
	}
	check := &roCheck{flow: flow, coll: coll, roMaps: roMaps}
	flow.visit(func(i int, in asm.Instruction, st *flowState, entryBody bool) {
		check.checkStore(i, in, st, entryBody)
		check.checkCall(i, in, st, entryBody)
	})
	if check.count == 0 {
		return nil
	}
	return check.err(spec.Name)
}

// checkExitProximity verifies every exit instruction in the main program
// has a tailcall_epilogue call or bpf_tail_call within the preceding
// ExitProximityWindow. Only the main program is scanned — plugin ELFs
// often carry subprogram bodies (e.g. tailcall_epilogue's own
// implementation, emitted by clang when the SDK header is included) after
// the main program, and those have their own exit that we must not
// mistake for a plugin exit.
//
// This catches hand-written plugins that forget the epilogue on a branch
// far from any call. It goes by distance in the file and not by control
// flow, so a direct return close to another path's call passes. Only the
// counters lose by it: the packets of that return are not counted. It does
// not follow calls either: an entry that returns what a __noinline function
// calling tailcall_epilogue returns is refused, as plugin-sdk.md says, unless
// another path's epilogue call or tail call is within the window before it.
func checkExitProximity(spec *ebpf.ProgramSpec) error {
	ins := spec.Instructions
	subprogs := knownSubprogNames(ins)
	for i, in := range ins {
		// See knownSubprogNames: only Symbol()s that match a called
		// subprogram terminate the scan. A forged symbol mid-main must
		// not let an exit-without-epilogue slip through.
		if i > 0 {
			if sym := in.Symbol(); sym != "" {
				if _, ok := subprogs[sym]; ok {
					break
				}
			}
		}
		if in.OpCode.JumpOp() != asm.Exit {
			continue
		}
		start := max(i-ExitProximityWindow, 0)
		covered := false
		for j := i - 1; j >= start; j-- {
			prev := ins[j]
			if isBpfTailCall(prev) {
				covered = true
				break
			}
			if prev.IsFunctionCall() && prev.Reference() == SymTailcallEpilogue {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf(
				"plugin program %q has an exit at instruction %d with no "+
					"%s call or bpf_tail_call in the previous %d instructions; "+
					"wrap the program with VINBERO_PLUGIN or ensure every "+
					"`return` goes through tailcall_epilogue, called in the entry "+
					"function itself (a __noinline function that calls it is not followed)",
				spec.Name, i, SymTailcallEpilogue, ExitProximityWindow,
			)
		}
	}
	return nil
}

// helperCName returns the name a C program calls the helper fn by, such as
// bpf_xdp_load_bytes for asm.FnXdpLoadBytes.
func helperCName(fn asm.BuiltinFunc) string {
	name, ok := strings.CutPrefix(fn.String(), "Fn")
	if !ok {
		return fn.String()
	}
	var b strings.Builder
	b.WriteString("bpf")
	prev := '_'
	for _, c := range name {
		if unicode.IsUpper(c) && (unicode.IsLower(prev) || unicode.IsDigit(prev) || prev == '_') {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(c))
		prev = c
	}
	return b.String()
}
