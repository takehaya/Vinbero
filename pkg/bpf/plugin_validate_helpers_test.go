package bpf

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
